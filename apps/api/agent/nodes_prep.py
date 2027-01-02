from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, TypedDict

from agent.auditor import wrap_untrusted
from agent.dedup import (
    compute_failure_fingerprint,
    extract_failure_signature,
    normalize_repo_key,
)
from agent.investigator import InvestigationResult, run_investigation
from agent.languages import LanguageId, get_language_adapter, resolve_npm_test_command
from agent.policy import LoadedPolicy
from agent.prompts import TRIAGE_SYSTEM
from agent.router import BudgetExceededError, RouterError, StructuredLLMClient
from agent.schemas import (
    AuditVerdict,
    FailureReport,
    LLMUsageRecord,
    ModelTask,
    PatchAttemptRecord,
    PatchProposal,
    ProofBundle,
    ReproductionResult,
    RetrievedFile,
    RiskAssessment,
    RunStatus,
    TriageResult,
    VerificationResult,
)
from agent.test_reports import TestReportSummary
from config import Settings
from db.runs import FingerprintCheckResult
from observability.langfuse_tracer import RunTracer
from retrieval.hybrid import CodeRetriever
from retrieval.schemas import RetrievalDiagnostics
from sandbox.base import SandboxProvider

EventCallback = Callable[[str, dict[str, Any]], None]
DedupCheckCallback = Callable[[str, str, str, str, int, bool], FingerprintCheckResult]

# patch + verify + audit + risk_gate must all fit within remaining step budget.
MIN_STEPS_FOR_PATCH_CYCLE = 4


@dataclass(frozen=True)
class BudgetConfig:
    max_steps: int = 13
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
    retrieval_diagnostics: RetrievalDiagnostics | None
    investigation: InvestigationResult | None
    reproduction: ReproductionResult | None
    reproduction_report: TestReportSummary | None
    repro_command: list[str]
    verify_command: list[str]
    regression_command: list[str] | None
    current_patch: PatchProposal | None
    current_diff: str
    patched_files: dict[str, str]
    verification: VerificationResult | None
    audit_verdict: AuditVerdict | None
    risk_assessment: RiskAssessment | None
    proof_bundle: ProofBundle | None
    loaded_policy: LoadedPolicy
    language: LanguageId
    history: list[PatchAttemptRecord]
    usage: list[LLMUsageRecord]
    abort_reason: str | None


@dataclass(frozen=True)
class NodeContext:
    router: StructuredLLMClient
    sandbox: SandboxProvider
    retriever: CodeRetriever
    budget: BudgetConfig
    clock: Callable[[], float]
    tracer: RunTracer
    on_event: EventCallback | None = None
    flaky_check: bool = False
    sandbox_provider: str = "docker"
    network_disabled: bool = True
    signing_private_key: str | None = None
    audit_skip_reason: str | None = None
    dedup_check: DedupCheckCallback | None = None
    recent_pr_count_fn: Callable[[str], int] | None = None
    force: bool = False
    repo_key: str | None = None
    run_id: str | None = None

    def effective_max_retries(self, state: GraphState) -> int:
        loaded = state.get("loaded_policy")
        if loaded is None:
            return self.budget.max_patch_retries
        return min(self.budget.max_patch_retries, loaded.policy.max_retries)

    def emit(self, event_type: str, payload: dict[str, Any]) -> None:
        if self.on_event is not None:
            self.on_event(event_type, payload)
        if event_type in {"node.completed", "risk_gate.evaluated"}:
            node = str(payload.get("node", event_type))
            step = int(payload.get("step", 0))
            self.tracer.record_node(node, step=step, payload=payload)

    def check_entry_budget(
        self, state: GraphState, *, min_steps_remaining: int = 1
    ) -> str | None:
        steps = state.get("steps", 0)
        deadline = state["deadline"]
        if self.clock() >= deadline:
            return f"Wall-clock budget exceeded ({self.budget.max_wall_clock_seconds:.0f}s)"
        if self.budget.max_steps - steps < min_steps_remaining:
            return (
                f"Step budget exhausted ({steps}/{self.budget.max_steps} steps used; "
                f"need {min_steps_remaining} remaining)"
            )
        return None


def signature_matches(
    combined_output: str,
    triage: TriageResult,
    report: FailureReport,
    *,
    language: LanguageId = "python",
) -> tuple[bool, bool, str]:
    return get_language_adapter(language).matches_failure_signature(
        combined_output, triage, report
    )


def remaining_sandbox_timeout(deadline: float, clock: Callable[[], float], cap: int) -> int:
    remaining = deadline - clock()
    if remaining <= 0:
        raise BudgetExceededError("Wall-clock deadline reached before sandbox execution")
    return max(1, min(cap, math.ceil(remaining)))


def build_repro_command(
    report: FailureReport,
    triage: TriageResult,
    *,
    language: LanguageId = "python",
) -> list[str]:
    return get_language_adapter(language).build_repro_command(report, triage)


def make_ingest_node(ctx: NodeContext) -> Callable[[GraphState], dict[str, Any]]:
    def ingest_node(state: GraphState) -> dict[str, Any]:
        budget_error = ctx.check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = state.get("steps", 0) + 1
        ctx.emit("node.started", {"node": "ingest", "step": steps})
        report = state["report"]
        usage = list(state.get("usage", []))
        lang: LanguageId = state.get("language", "python")
        lang_name = get_language_adapter(lang).display_name
        prompt = (
            f"Fixture ID: {report.fixture_id}\n"
            f"Language: {lang_name}\n"
            f"Failure traceback:\n{wrap_untrusted(report.raw_trace)}"
        )
        try:
            response = ctx.router.generate_structured(
                ModelTask.TRIAGE,
                system_instruction=TRIAGE_SYSTEM,
                prompt=prompt,
                schema=TriageResult,
                deadline=state["deadline"],
            )
        except BudgetExceededError as exc:
            ctx.emit("node.completed", {"node": "ingest", "step": steps, "ok": False})
            return {
                "steps": steps,
                "status": RunStatus.BUDGET_EXCEEDED,
                "abort_reason": str(exc),
            }
        except RouterError as exc:
            ctx.emit("node.completed", {"node": "ingest", "step": steps, "ok": False})
            return {
                "steps": steps,
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": f"Triage failed: {exc}",
            }

        usage.append(response.usage)
        ctx.emit(
            "node.completed",
            {
                "node": "ingest",
                "step": steps,
                "ok": True,
                "exception_type": response.parsed.exception_type,
                "failing_test_id": response.parsed.failing_test_id,
            },
        )
        return {"steps": steps, "triage": response.parsed, "usage": usage}

    return ingest_node


def make_retrieve_node(ctx: NodeContext) -> Callable[[GraphState], dict[str, Any]]:
    def retrieve_node(state: GraphState) -> dict[str, Any]:
        budget_error = ctx.check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = state.get("steps", 0) + 1
        ctx.emit("node.started", {"node": "retrieve", "step": steps})
        triage = state["triage"]
        if triage is None:
            return {
                "steps": steps,
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": "Missing triage result before retrieve",
            }
        try:
            retrieved, diagnostics = ctx.retriever.retrieve(
                state["report"].fixture_id,
                state["workspace_files"],
                state["report"].raw_trace,
                triage,
                deadline=state["deadline"],
            )
        except BudgetExceededError as exc:
            ctx.emit("node.completed", {"node": "retrieve", "step": steps, "ok": False})
            return {
                "steps": steps,
                "status": RunStatus.BUDGET_EXCEEDED,
                "abort_reason": str(exc),
            }
        ctx.emit(
            "node.completed",
            {
                "node": "retrieve",
                "step": steps,
                "ok": True,
                "mode": diagnostics.mode,
                "retrieval_backend": diagnostics.backend,
                "retrieval_duration_ms": diagnostics.duration_ms,
                "files": [item.path for item in retrieved],
                "indexed_chunks": diagnostics.indexed_chunks,
                "skipped_unchanged": diagnostics.skipped_unchanged,
            },
        )
        return {
            "steps": steps,
            "retrieved_files": retrieved,
            "retrieval_diagnostics": diagnostics,
        }

    return retrieve_node


def make_reproduce_node(ctx: NodeContext) -> Callable[[GraphState], dict[str, Any]]:
    def _abort(
        steps: int,
        repro: ReproductionResult,
        status: RunStatus,
        event_extra: dict[str, Any],
        repro_cmd: list[str] | None = None,
    ) -> dict[str, Any]:
        ctx.emit(
            "node.completed",
            {"node": "reproduce", "step": steps, "reproduced": False, **event_extra},
        )
        out: dict[str, Any] = {
            "steps": steps,
            "reproduction": repro,
            "status": status,
            "abort_reason": repro.reason,
        }
        if repro_cmd is not None:
            out["repro_command"] = repro_cmd
        return out

    def reproduce_node(state: GraphState) -> dict[str, Any]:
        budget_error = ctx.check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = state.get("steps", 0) + 1
        ctx.emit("node.started", {"node": "reproduce", "step": steps})
        triage = state["triage"]
        if triage is None:
            return {
                "steps": steps,
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": "Missing triage result before reproduce",
            }

        report = state["report"]
        try:
            timeout = remaining_sandbox_timeout(
                state["deadline"], ctx.clock, ctx.budget.sandbox_timeout_seconds
            )
        except BudgetExceededError as exc:
            return {
                "steps": steps,
                "status": RunStatus.BUDGET_EXCEEDED,
                "abort_reason": str(exc),
            }

        lang: LanguageId = state.get("language", "python")
        repro_cmd = build_repro_command(report, triage, language=lang)
        repro_cmd = resolve_npm_test_command(repro_cmd, state["workspace_files"])
        result = ctx.sandbox.run(state["workspace_files"], repro_cmd, timeout_seconds=timeout)
        combined = f"{result.stdout}\n{result.stderr}"
        matched_exception, matched_test_id, expected_exception = signature_matches(
            combined, triage, report, language=lang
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
            return _abort(steps, repro, RunStatus.REPRODUCTION_FAILED, {"timed_out": True})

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
            return _abort(steps, repro, RunStatus.REPRODUCTION_FAILED, {"exit_code": 0})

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
            return _abort(
                steps, repro, RunStatus.REPRODUCTION_FAILED, {"exit_code": result.exit_code}
            )

        loaded_policy = state["loaded_policy"]
        required_repro_runs = max(
            loaded_policy.policy.flaky_check_runs,
            2 if ctx.flaky_check else 1,
        )
        flaky_checks_passed = 1
        if required_repro_runs >= 2:
            try:
                timeout_2 = remaining_sandbox_timeout(
                    state["deadline"], ctx.clock, ctx.budget.sandbox_timeout_seconds
                )
            except BudgetExceededError as exc:
                return {
                    "steps": steps,
                    "repro_command": repro_cmd,
                    "status": RunStatus.BUDGET_EXCEEDED,
                    "abort_reason": str(exc),
                }
            result_2 = ctx.sandbox.run(
                state["workspace_files"], repro_cmd, timeout_seconds=timeout_2
            )
            if result_2.timed_out:
                repro = ReproductionResult(
                    reproduced=False,
                    exit_code=result_2.exit_code,
                    matched_exception=False,
                    matched_test_id=False,
                    stdout=result_2.stdout,
                    stderr=result_2.stderr,
                    timed_out=True,
                    reason="Second reproduction check timed out inside sandbox",
                    flaky_checks_passed=0,
                )
                return _abort(
                    steps, repro, RunStatus.REPRODUCTION_FAILED, {"timed_out": True}, repro_cmd
                )
            if result_2.exit_code == 0:
                repro = ReproductionResult(
                    reproduced=False,
                    exit_code=0,
                    matched_exception=False,
                    matched_test_id=False,
                    stdout=result_2.stdout,
                    stderr=result_2.stderr,
                    timed_out=False,
                    reason=(
                        "Flaky test detected: failed on reproduction run #1 "
                        "but passed on run #2"
                    ),
                    flaky_checks_passed=0,
                )
                return _abort(
                    steps,
                    repro,
                    RunStatus.FLAKY_TEST,
                    {"flaky": True, "exit_code": 0},
                    repro_cmd,
                )
            combined_2 = f"{result_2.stdout}\n{result_2.stderr}"
            matched_exc_2, _matched_test_2, expected_exc_2 = signature_matches(
                combined_2, triage, report, language=lang
            )
            if not matched_exc_2:
                repro = ReproductionResult(
                    reproduced=False,
                    exit_code=result_2.exit_code,
                    matched_exception=False,
                    matched_test_id=False,
                    stdout=result_2.stdout,
                    stderr=result_2.stderr,
                    timed_out=False,
                    reason=(
                        "Flaky test detected: run #1 matched "
                        f"{expected_exc_2!r} but run #2 failed with a different error"
                    ),
                    flaky_checks_passed=0,
                )
                return _abort(
                    steps,
                    repro,
                    RunStatus.FLAKY_TEST,
                    {"flaky": True, "exit_code": result_2.exit_code},
                    repro_cmd,
                )
            flaky_checks_passed = 2

        repro = ReproductionResult(
            reproduced=True,
            exit_code=result.exit_code,
            matched_exception=matched_exception,
            matched_test_id=matched_test_id,
            stdout=result.stdout,
            stderr=result.stderr,
            timed_out=False,
            reason="Exact failure reproduced inside isolated sandbox",
            flaky_checks_passed=flaky_checks_passed,
            deps_installed=list(result.deps_installed) if result.deps_installed else None,
            deps_skipped=list(result.deps_skipped) if result.deps_skipped else None,
            deps_binary_only=result.deps_binary_only,
            language=result.language or lang,
            network_disabled=result.network_disabled,
            isolation_mode=result.isolation_mode,
            fs_isolated=result.fs_isolated,
        )
        ctx.emit(
            "node.completed",
            {
                "node": "reproduce",
                "step": steps,
                "reproduced": True,
                "exit_code": result.exit_code,
                "flaky_checks_passed": flaky_checks_passed,
                **(
                    {"network_disabled": result.network_disabled}
                    if result.network_disabled is not None
                    else {}
                ),
                **(
                    {"isolation_mode": result.isolation_mode}
                    if result.isolation_mode is not None
                    else {}
                ),
                **(
                    {"fs_isolated": result.fs_isolated}
                    if result.fs_isolated is not None
                    else {}
                ),
                **(
                    {"deps_installed": list(result.deps_installed)}
                    if result.deps_installed
                    else {}
                ),
                **(
                    {"deps_skipped": list(result.deps_skipped)}
                    if result.deps_skipped
                    else {}
                ),
                **({"deps_warning": result.deps_warning} if result.deps_warning else {}),
            },
        )
        if ctx.dedup_check is not None and loaded_policy.policy.dedup_window_minutes > 0:
            effective_repo_key = normalize_repo_key(ctx.repo_key or report.fixture_id)
            effective_run_id = ctx.run_id or report.fixture_id
            failure_items = extract_failure_signature(
                triage, result.stdout, result.stderr, language=lang
            )
            fingerprint = compute_failure_fingerprint(
                effective_repo_key, repro_cmd, failure_items
            )
            hit = ctx.dedup_check(
                fingerprint,
                effective_repo_key,
                " ".join(repro_cmd),
                effective_run_id,
                loaded_policy.policy.dedup_window_minutes,
                ctx.force,
            )
            if hit.deduplicated:
                reason = (
                    f"Deduplicated against prior run {hit.prior_run_id} "
                    f"(hit #{hit.hit_count})"
                )
                ctx.emit(
                    "run.deduplicated",
                    {
                        "node": "dedup",
                        "step": steps,
                        "fingerprint": fingerprint,
                        "prior_run_id": hit.prior_run_id,
                        "hit_count": hit.hit_count,
                        "expires_at": hit.expires_at.isoformat(),
                    },
                )
                return {
                    "steps": steps,
                    "repro_command": repro_cmd,
                    "reproduction": repro,
                    "reproduction_report": result.test_report,
                    "status": RunStatus.DEDUPLICATED,
                    "abort_reason": reason,
                }
        return {
            "steps": steps,
            "repro_command": repro_cmd,
            "reproduction": repro,
            "reproduction_report": result.test_report,
        }

    return reproduce_node


def make_investigate_node(ctx: NodeContext) -> Callable[[GraphState], dict[str, Any]]:
    def investigate_node(state: GraphState) -> dict[str, Any]:
        reproduction = state.get("reproduction")
        if reproduction is None or not reproduction.reproduced:
            return {
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": "Refusing to investigate before exact failure reproduction",
            }
        triage = state.get("triage")
        if triage is None:
            return {"investigation": None}

        lang: LanguageId = state.get("language", "python")
        repro_trace = "\n".join(
            part for part in (reproduction.stdout, reproduction.stderr) if part
        )
        inv = run_investigation(
            workspace_files=state["workspace_files"],
            router=ctx.router,
            triage=triage,
            reproduction_trace=repro_trace,
            retrieved=state.get("retrieved_files", []),
            language=lang,
            deadline=state["deadline"],
            clock=ctx.clock,
        )
        cur_steps = state.get("steps", 0)
        if inv.skipped:
            ctx.emit(
                "node.completed",
                {
                    "node": "investigate",
                    "step": cur_steps,
                    "skipped": True,
                    "skip_reason": inv.skip_reason,
                    "tool_calls": 0,
                    "files_inspected": [],
                },
            )
            return {"investigation": inv}

        budget_error = ctx.check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = cur_steps + 1
        ctx.emit("node.started", {"node": "investigate", "step": steps})
        usage = list(state.get("usage", []))
        usage.extend(inv.usage)
        ctx.emit(
            "node.completed",
            {
                "node": "investigate",
                "step": steps,
                "ok": True,
                "skipped": False,
                "tool_calls": len(inv.tool_calls),
                "tools_used": [str(tc.get("tool", "")) for tc in inv.tool_calls],
                "files_inspected": inv.files_inspected,
                "total_chars": inv.total_chars,
            },
        )
        return {"steps": steps, "investigation": inv, "usage": usage}

    return investigate_node
