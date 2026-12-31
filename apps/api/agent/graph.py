from __future__ import annotations

import difflib
import math
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Literal, TypedDict

from langgraph.graph import END, START, StateGraph

from agent.router import BudgetExceededError, RouterError, StructuredLLMClient
from agent.schemas import (
    AgentRunResult,
    FailureReport,
    FileEdit,
    LLMUsageRecord,
    ModelTask,
    PatchAttemptRecord,
    PatchProposal,
    ReproductionResult,
    RetrievedFile,
    RunStatus,
    TriageResult,
    VerificationResult,
)
from config import Settings
from sandbox.base import SandboxPathError, SandboxProvider
from sandbox.docker_impl import validate_relative_path

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")

_TRIAGE_SYSTEM = (
    "You are PatchPilot's CI failure triage parser. Extract the exact failing pytest node ID, "
    "primary exception type, short distinctive error substring, suspected relative source file "
    "paths, and a concise one-sentence summary from the provided traceback."
)

_PATCH_SYSTEM = (
    "You are PatchPilot's minimal bug-fix generator. Fix the root cause in existing non-test "
    "source files only. Never modify, skip, or delete test files. Return complete updated "
    "contents for each edited source file."
)


@dataclass(frozen=True)
class BudgetConfig:
    max_steps: int = 10
    max_patch_retries: int = 3
    max_wall_clock_seconds: float = 120.0
    sandbox_timeout_seconds: int = 60

    @classmethod
    def from_settings(cls, settings: Settings) -> BudgetConfig:
        return cls(
            max_steps=settings.agent_max_steps,
            max_patch_retries=settings.agent_max_patch_retries,
            max_wall_clock_seconds=settings.agent_max_wall_clock_seconds,
            sandbox_timeout_seconds=settings.sandbox_timeout_seconds,
        )


class GraphState(TypedDict, total=False):
    report: FailureReport
    workspace_files: dict[str, str]
    status: RunStatus
    steps: int
    patch_attempts: int
    started_at: float
    deadline: float
    triage: TriageResult | None
    retrieved_files: list[RetrievedFile]
    reproduction: ReproductionResult | None
    current_patch: PatchProposal | None
    current_diff: str
    verification: VerificationResult | None
    history: list[PatchAttemptRecord]
    usage: list[LLMUsageRecord]
    abort_reason: str | None


def is_test_path(rel_path: str) -> bool:
    posix = PurePosixPath(rel_path)
    parts = [p.lower() for p in posix.parts]
    name = posix.name.lower()
    if any(part in ("test", "tests") for part in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"


def validate_patch_edits(
    edits: list[FileEdit], workspace_files: Mapping[str, str]
) -> dict[str, str]:
    patched: dict[str, str] = {}
    for edit in edits:
        try:
            normalized = validate_relative_path(edit.path).as_posix()
        except SandboxPathError as exc:
            raise ValueError(f"Rejected unsafe edit path {edit.path!r}") from exc
        if normalized not in workspace_files:
            raise ValueError(f"Edit target does not exist in workspace: {normalized}")
        if is_test_path(normalized):
            raise ValueError(f"Refusing to modify test file: {normalized}")
        if normalized in patched:
            raise ValueError(f"Duplicate edit target in proposal: {normalized}")
        patched[normalized] = edit.updated_content
    return patched


def build_unified_diff(
    workspace_files: Mapping[str, str], patched_files: Mapping[str, str]
) -> str:
    chunks: list[str] = []
    for path in sorted(patched_files):
        old_lines = workspace_files[path].splitlines(keepends=True)
        new_lines = patched_files[path].splitlines(keepends=True)
        diff = difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{path}", tofile=f"b/{path}")
        chunks.extend(diff)
    return "".join(chunks)


def _retrieve_files(
    workspace_files: Mapping[str, str],
    raw_trace: str,
    triage: TriageResult,
    *,
    top_k: int = 5,
) -> list[RetrievedFile]:
    query_tokens = {tok.lower() for tok in _TOKEN_RE.findall(raw_trace + " " + triage.summary)}
    suspected = {p.replace("\\", "/").lstrip("./").lower() for p in triage.suspected_files}
    test_module_hint = triage.failing_test_id.split("::")[0].replace("\\", "/").lower()

    scored: list[RetrievedFile] = []
    for path, content in sorted(workspace_files.items()):
        lower_path = path.lower()
        path_tokens = {tok.lower() for tok in _TOKEN_RE.findall(path)}
        content_tokens = {tok.lower() for tok in _TOKEN_RE.findall(content)}
        score = float(len(query_tokens & content_tokens))
        score += 3.0 * float(len(query_tokens & path_tokens))
        if lower_path in suspected:
            score += 20.0
        if any(s and lower_path.endswith(s) for s in suspected):
            score += 10.0
        if lower_path == test_module_hint:
            score += 8.0
        if not is_test_path(path) and path.endswith(".py"):
            score += 1.0
        scored.append(RetrievedFile(path=path, content=content, score=score))

    scored.sort(key=lambda item: (-item.score, item.path))
    return scored[:top_k]


def _signature_matches(
    combined_output: str,
    triage: TriageResult,
    report: FailureReport,
) -> tuple[bool, bool, str]:
    lower_out = combined_output.lower()
    expected_exception = (report.expected_exception_hint or triage.exception_type).strip()
    matched_exception = bool(expected_exception) and expected_exception.lower() in lower_out

    test_target = (report.failing_test_hint or triage.failing_test_id).strip()
    test_name = test_target.split("::")[-1].strip() if test_target else ""
    matched_test_id = bool(test_target) and (
        test_target.lower() in lower_out or (bool(test_name) and test_name.lower() in lower_out)
    )
    return matched_exception, matched_test_id, expected_exception


def _remaining_sandbox_timeout(deadline: float, clock: Callable[[], float], cap: int) -> int:
    remaining = deadline - clock()
    if remaining <= 0:
        raise BudgetExceededError("Wall-clock deadline reached before sandbox execution")
    return max(1, min(cap, math.ceil(remaining)))


def _build_repro_command(report: FailureReport, triage: TriageResult) -> list[str]:
    target = (report.failing_test_hint or triage.failing_test_id).strip()
    if target and "::" in target:
        return ["pytest", "-q", target]
    return list(report.test_command)


def _format_patch_prompt(
    report: FailureReport,
    triage: TriageResult,
    reproduction: ReproductionResult,
    retrieved: list[RetrievedFile],
    history: list[PatchAttemptRecord],
) -> str:
    sections = [
        "## Failure Summary",
        triage.summary,
        f"Failing test: {triage.failing_test_id}",
        f"Expected exception: {triage.exception_type}",
        "",
        "## Reproduced Sandbox Failure Output",
        reproduction.stdout.strip(),
    ]
    if reproduction.stderr.strip():
        sections.extend(["### stderr", reproduction.stderr.strip()])

    sections.extend(["", "## Relevant Files"])
    for item in retrieved:
        label = " (test file — read-only, DO NOT edit)" if is_test_path(item.path) else ""
        sections.append(f"### {item.path}{label}\n```python\n{item.content}\n```")

    if history:
        sections.extend(["", "## Previous Failed Patch Attempts"])
        for record in history:
            sections.append(f"### Attempt {record.attempt}: {record.proposal.rationale}")
            if record.unified_diff:
                sections.append(f"```diff\n{record.unified_diff}\n```")
            if record.error:
                sections.append(f"Validation error: {record.error}")
            if record.verify_stdout.strip():
                sections.append(f"Verification stdout:\n{record.verify_stdout.strip()}")
            if record.verify_stderr.strip():
                sections.append(f"Verification stderr:\n{record.verify_stderr.strip()}")

    return "\n".join(sections)


def build_graph(
    *,
    router: StructuredLLMClient,
    sandbox: SandboxProvider,
    budget: BudgetConfig | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> Any:
    cfg = budget or BudgetConfig()

    def _check_entry_budget(
        state: GraphState, *, min_steps_remaining: int = 1
    ) -> str | None:
        steps = state.get("steps", 0)
        deadline = state["deadline"]
        if clock() >= deadline:
            return f"Wall-clock budget exceeded ({cfg.max_wall_clock_seconds:.0f}s)"
        if cfg.max_steps - steps < min_steps_remaining:
            return (
                f"Step budget exhausted ({steps}/{cfg.max_steps} steps used; "
                f"need {min_steps_remaining} remaining)"
            )
        return None

    def ingest_node(state: GraphState) -> dict[str, Any]:
        budget_error = _check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = state.get("steps", 0) + 1
        report = state["report"]
        usage = list(state.get("usage", []))
        prompt = (
            f"Fixture ID: {report.fixture_id}\n"
            f"Failure traceback:\n{report.raw_trace}"
        )
        try:
            response = router.generate_structured(
                ModelTask.TRIAGE,
                system_instruction=_TRIAGE_SYSTEM,
                prompt=prompt,
                schema=TriageResult,
                deadline=state["deadline"],
            )
        except BudgetExceededError as exc:
            return {
                "steps": steps,
                "status": RunStatus.BUDGET_EXCEEDED,
                "abort_reason": str(exc),
            }
        except RouterError as exc:
            return {
                "steps": steps,
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": f"Triage failed: {exc}",
            }

        usage.append(response.usage)
        return {"steps": steps, "triage": response.parsed, "usage": usage}

    def retrieve_node(state: GraphState) -> dict[str, Any]:
        budget_error = _check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = state.get("steps", 0) + 1
        triage = state["triage"]
        if triage is None:
            return {
                "steps": steps,
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": "Missing triage result before retrieve",
            }
        retrieved = _retrieve_files(state["workspace_files"], state["report"].raw_trace, triage)
        return {"steps": steps, "retrieved_files": retrieved}

    def reproduce_node(state: GraphState) -> dict[str, Any]:
        budget_error = _check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = state.get("steps", 0) + 1
        triage = state["triage"]
        if triage is None:
            return {
                "steps": steps,
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": "Missing triage result before reproduce",
            }

        report = state["report"]
        try:
            timeout = _remaining_sandbox_timeout(
                state["deadline"], clock, cfg.sandbox_timeout_seconds
            )
        except BudgetExceededError as exc:
            return {
                "steps": steps,
                "status": RunStatus.BUDGET_EXCEEDED,
                "abort_reason": str(exc),
            }

        repro_cmd = _build_repro_command(report, triage)
        result = sandbox.run(state["workspace_files"], repro_cmd, timeout_seconds=timeout)
        combined = f"{result.stdout}\n{result.stderr}"
        matched_exception, matched_test_id, expected_exception = _signature_matches(
            combined, triage, report
        )

        if result.timed_out:
            repro = ReproductionResult(
                reproduced=False,
                exit_code=result.exit_code,
                matched_exception=False,
                matched_test_id=False,
                stdout=result.stdout,
                stderr=result.stderr,
                timed_out=True,
                reason="Reproduction timed out inside sandbox",
            )
            return {
                "steps": steps,
                "reproduction": repro,
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": repro.reason,
            }

        if result.exit_code == 0:
            repro = ReproductionResult(
                reproduced=False,
                exit_code=0,
                matched_exception=False,
                matched_test_id=False,
                stdout=result.stdout,
                stderr=result.stderr,
                timed_out=False,
                reason="Test suite passed inside sandbox; failure could not be reproduced",
            )
            return {
                "steps": steps,
                "reproduction": repro,
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": repro.reason,
            }

        if not matched_exception:
            repro = ReproductionResult(
                reproduced=False,
                exit_code=result.exit_code,
                matched_exception=False,
                matched_test_id=matched_test_id,
                stdout=result.stdout,
                stderr=result.stderr,
                timed_out=False,
                reason=(
                    f"Sandbox failed with a different error; expected {expected_exception!r}"
                ),
            )
            return {
                "steps": steps,
                "reproduction": repro,
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": repro.reason,
            }

        repro = ReproductionResult(
            reproduced=True,
            exit_code=result.exit_code,
            matched_exception=matched_exception,
            matched_test_id=matched_test_id,
            stdout=result.stdout,
            stderr=result.stderr,
            timed_out=False,
            reason="Exact failure reproduced inside isolated sandbox",
        )
        return {"steps": steps, "reproduction": repro}

    def patch_node(state: GraphState) -> dict[str, Any]:
        reproduction = state.get("reproduction")
        if reproduction is None or not reproduction.reproduced:
            return {
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": "Refusing to generate patch before exact failure reproduction",
            }

        budget_error = _check_entry_budget(state, min_steps_remaining=2)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        attempts = state.get("patch_attempts", 0)
        if attempts >= cfg.max_patch_retries:
            return {
                "status": RunStatus.MAX_RETRIES_EXCEEDED,
                "abort_reason": f"Reached max patch retries ({cfg.max_patch_retries})",
            }

        steps = state.get("steps", 0) + 1
        attempt_num = attempts + 1
        triage = state["triage"]
        if triage is None:
            return {
                "steps": steps,
                "patch_attempts": attempt_num,
                "status": RunStatus.PATCH_FAILED,
                "abort_reason": "Missing triage context during patch generation",
            }

        history = list(state.get("history", []))
        usage = list(state.get("usage", []))
        prompt = _format_patch_prompt(
            state["report"],
            triage,
            reproduction,
            state.get("retrieved_files", []),
            history,
        )

        try:
            response = router.generate_structured(
                ModelTask.PATCH,
                system_instruction=_PATCH_SYSTEM,
                prompt=prompt,
                schema=PatchProposal,
                deadline=state["deadline"],
            )
        except BudgetExceededError as exc:
            return {
                "steps": steps,
                "patch_attempts": attempt_num,
                "status": RunStatus.BUDGET_EXCEEDED,
                "abort_reason": str(exc),
            }
        except RouterError as exc:
            return {
                "steps": steps,
                "patch_attempts": attempt_num,
                "status": RunStatus.PATCH_FAILED,
                "abort_reason": f"Patch generation failed: {exc}",
            }

        usage.append(response.usage)
        proposal = response.parsed
        try:
            patched_files = validate_patch_edits(proposal.edits, state["workspace_files"])
        except ValueError as exc:
            history.append(
                PatchAttemptRecord(
                    attempt=attempt_num,
                    proposal=proposal,
                    unified_diff="",
                    verification_passed=False,
                    verify_stdout="",
                    verify_stderr="",
                    timed_out=False,
                    error=str(exc),
                )
            )
            return {
                "steps": steps,
                "patch_attempts": attempt_num,
                "usage": usage,
                "history": history,
                "status": RunStatus.PATCH_FAILED,
                "abort_reason": str(exc),
            }

        unified_diff = build_unified_diff(state["workspace_files"], patched_files)
        return {
            "steps": steps,
            "patch_attempts": attempt_num,
            "usage": usage,
            "current_patch": proposal,
            "current_diff": unified_diff,
        }

    def verify_node(state: GraphState) -> dict[str, Any]:
        budget_error = _check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = state.get("steps", 0) + 1
        proposal = state.get("current_patch")
        if proposal is None:
            return {
                "steps": steps,
                "status": RunStatus.PATCH_FAILED,
                "abort_reason": "Missing patch proposal before verify",
            }

        merged_files = dict(state["workspace_files"])
        for edit in proposal.edits:
            normalized = validate_relative_path(edit.path).as_posix()
            merged_files[normalized] = edit.updated_content

        try:
            timeout = _remaining_sandbox_timeout(
                state["deadline"], clock, cfg.sandbox_timeout_seconds
            )
        except BudgetExceededError as exc:
            return {
                "steps": steps,
                "status": RunStatus.BUDGET_EXCEEDED,
                "abort_reason": str(exc),
            }

        result = sandbox.run(merged_files, state["report"].test_command, timeout_seconds=timeout)
        passed = result.exit_code == 0 and not result.timed_out
        verification = VerificationResult(
            passed=passed,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            timed_out=result.timed_out,
        )
        history = list(state.get("history", []))
        history.append(
            PatchAttemptRecord(
                attempt=state.get("patch_attempts", 0),
                proposal=proposal,
                unified_diff=state.get("current_diff", ""),
                verification_passed=passed,
                verify_stdout=result.stdout,
                verify_stderr=result.stderr,
                timed_out=result.timed_out,
            )
        )
        updates: dict[str, Any] = {
            "steps": steps,
            "verification": verification,
            "history": history,
        }
        if passed:
            updates["status"] = RunStatus.VERIFIED
        return updates

    def _after_ingest(state: GraphState) -> Literal["retrieve", "__end__"]:
        return "__end__" if state.get("status") != RunStatus.RUNNING else "retrieve"

    def _after_retrieve(state: GraphState) -> Literal["reproduce", "__end__"]:
        return "__end__" if state.get("status") != RunStatus.RUNNING else "reproduce"

    def _after_reproduce(state: GraphState) -> Literal["patch", "__end__"]:
        if state.get("status") != RunStatus.RUNNING:
            return "__end__"
        repro = state.get("reproduction")
        if repro is None or not repro.reproduced:
            return "__end__"
        if clock() >= state["deadline"]:
            return "__end__"
        if cfg.max_steps - state.get("steps", 0) < 2:
            return "__end__"
        return "patch"

    def _after_patch(state: GraphState) -> Literal["verify", "__end__"]:
        return "__end__" if state.get("status") != RunStatus.RUNNING else "verify"

    def _after_verify(state: GraphState) -> Literal["patch", "__end__"]:
        if state.get("status") != RunStatus.RUNNING:
            return "__end__"
        if state.get("patch_attempts", 0) >= cfg.max_patch_retries:
            return "__end__"
        if clock() >= state["deadline"]:
            return "__end__"
        if cfg.max_steps - state.get("steps", 0) < 2:
            return "__end__"
        return "patch"

    workflow = StateGraph(GraphState)
    workflow.add_node("ingest", ingest_node)
    workflow.add_node("retrieve", retrieve_node)
    workflow.add_node("reproduce", reproduce_node)
    workflow.add_node("patch", patch_node)
    workflow.add_node("verify", verify_node)

    workflow.add_edge(START, "ingest")
    workflow.add_conditional_edges("ingest", _after_ingest, {"retrieve": "retrieve", END: END})
    workflow.add_conditional_edges(
        "retrieve", _after_retrieve, {"reproduce": "reproduce", END: END}
    )
    workflow.add_conditional_edges("reproduce", _after_reproduce, {"patch": "patch", END: END})
    workflow.add_conditional_edges("patch", _after_patch, {"verify": "verify", END: END})
    workflow.add_conditional_edges("verify", _after_verify, {"patch": "patch", END: END})

    return workflow.compile()


def _finalize_status(final_state: Mapping[str, Any], budget: BudgetConfig, now: float) -> tuple[
    RunStatus, str | None
]:
    status: RunStatus = final_state.get("status", RunStatus.RUNNING)
    abort_reason: str | None = final_state.get("abort_reason")
    if status != RunStatus.RUNNING:
        return status, abort_reason
    steps = int(final_state.get("steps", 0))
    patch_attempts = int(final_state.get("patch_attempts", 0))
    deadline = float(final_state.get("deadline", now))
    if patch_attempts >= budget.max_patch_retries:
        return (
            RunStatus.MAX_RETRIES_EXCEEDED,
            f"Reached max patch retries ({budget.max_patch_retries})",
        )
    if now >= deadline:
        return (
            RunStatus.BUDGET_EXCEEDED,
            f"Wall-clock budget exceeded ({budget.max_wall_clock_seconds:.0f}s)",
        )
    if budget.max_steps - steps < 2:
        return (
            RunStatus.BUDGET_EXCEEDED,
            f"Step budget exhausted ({steps}/{budget.max_steps} steps used; need 2 remaining)",
        )
    return RunStatus.BUDGET_EXCEEDED, "Graph terminated before reaching verified state"


def run_remediation(
    *,
    report: FailureReport,
    workspace_files: Mapping[str, str],
    router: StructuredLLMClient,
    sandbox: SandboxProvider,
    budget: BudgetConfig | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> AgentRunResult:
    cfg = budget or BudgetConfig()
    started_at = clock()
    deadline = started_at + cfg.max_wall_clock_seconds
    compiled = build_graph(router=router, sandbox=sandbox, budget=cfg, clock=clock)

    initial_state: GraphState = {
        "report": report,
        "workspace_files": dict(workspace_files),
        "status": RunStatus.RUNNING,
        "steps": 0,
        "patch_attempts": 0,
        "started_at": started_at,
        "deadline": deadline,
        "triage": None,
        "retrieved_files": [],
        "reproduction": None,
        "current_patch": None,
        "current_diff": "",
        "verification": None,
        "history": [],
        "usage": [],
        "abort_reason": None,
    }
    final_state: dict[str, Any] = compiled.invoke(
        initial_state,
        config={"recursion_limit": cfg.max_steps + 2},
    )
    now = clock()
    status, abort_reason = _finalize_status(final_state, cfg, now)

    return AgentRunResult(
        fixture_id=report.fixture_id,
        status=status,
        steps=int(final_state.get("steps", 0)),
        patch_attempts=int(final_state.get("patch_attempts", 0)),
        elapsed_seconds=max(0.0, now - started_at),
        triage=final_state.get("triage"),
        reproduction=final_state.get("reproduction"),
        final_diff=str(final_state.get("current_diff", "")),
        verification=final_state.get("verification"),
        history=list(final_state.get("history", [])),
        usage=list(final_state.get("usage", [])),
        abort_reason=abort_reason,
    )
