from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal

from langgraph.graph import END, START, StateGraph

from agent.languages import (
    LanguageId,
    detect_language,
    get_language_adapter,
    is_any_test_path,
    validate_test_command,
)
from agent.nodes_patch import (
    make_audit_node,
    make_patch_node,
    make_risk_gate_node,
    make_verify_node,
)
from agent.nodes_prep import (
    MIN_STEPS_FOR_PATCH_CYCLE,
    BudgetConfig,
    DedupCheckCallback,
    EventCallback,
    GraphState,
    NodeContext,
    build_repro_command,
    make_ingest_node,
    make_investigate_node,
    make_reproduce_node,
    make_retrieve_node,
    signature_matches,
)
from agent.patcher import apply_anchored_edits
from agent.policy import RepoPolicy, load_policy_from_workspace
from agent.prompts import (
    PATCH_SYSTEM,
    TRIAGE_SYSTEM,
    extract_failure_tail,
    format_patch_prompt,
)
from agent.router import StructuredLLMClient
from agent.schemas import AgentRunResult, FailureReport, FileEdit, RunStatus
from observability.langfuse_tracer import NoOpTracer, RunTracer
from retrieval.hybrid import CodeRetriever, HybridCodeRetriever
from sandbox.base import SandboxProvider

# Backwards-compatible aliases for callers and unit tests.
_TRIAGE_SYSTEM = TRIAGE_SYSTEM
_PATCH_SYSTEM = PATCH_SYSTEM
_MIN_STEPS_FOR_PATCH_CYCLE = MIN_STEPS_FOR_PATCH_CYCLE
_signature_matches = signature_matches
_build_repro_command = build_repro_command
_extract_failure_tail = extract_failure_tail
_format_patch_prompt = format_patch_prompt

__all__ = [
    "BudgetConfig",
    "DedupCheckCallback",
    "EventCallback",
    "GraphState",
    "build_graph",
    "is_test_path",
    "run_remediation",
    "validate_patch_edits",
]


def is_test_path(rel_path: str) -> bool:
    return is_any_test_path(rel_path)


def validate_patch_edits(
    edits: list[FileEdit],
    workspace_files: Mapping[str, str],
    *,
    forbidden_paths: Sequence[str] = (),
    language: LanguageId = "python",
) -> dict[str, str]:
    adapter = get_language_adapter(language)
    policy = RepoPolicy(forbidden_paths=list(forbidden_paths))
    patched, _diff = apply_anchored_edits(workspace_files, edits, adapter, policy)
    return patched


def build_graph(
    *,
    router: StructuredLLMClient,
    sandbox: SandboxProvider,
    retriever: CodeRetriever | None = None,
    budget: BudgetConfig | None = None,
    clock: Callable[[], float] = time.monotonic,
    on_event: EventCallback | None = None,
    tracer: RunTracer | None = None,
    flaky_check: bool = False,
    sandbox_provider: str = "docker",
    network_disabled: bool = True,
    signing_private_key: str | None = None,
    audit_skip_reason: str | None = None,
    dedup_check: DedupCheckCallback | None = None,
    recent_pr_count_fn: Callable[[str], int] | None = None,
    force: bool = False,
    repo_key: str | None = None,
    run_id: str | None = None,
) -> Any:
    cfg = budget or BudgetConfig()
    ctx = NodeContext(
        router=router,
        sandbox=sandbox,
        retriever=retriever or HybridCodeRetriever(),
        budget=cfg,
        clock=clock,
        tracer=tracer or NoOpTracer(),
        on_event=on_event,
        flaky_check=flaky_check,
        sandbox_provider=sandbox_provider,
        network_disabled=network_disabled,
        signing_private_key=signing_private_key,
        audit_skip_reason=audit_skip_reason,
        dedup_check=dedup_check,
        recent_pr_count_fn=recent_pr_count_fn,
        force=force,
        repo_key=repo_key,
        run_id=run_id,
    )

    def _after_ingest(state: GraphState) -> Literal["retrieve", "__end__"]:
        return "__end__" if state.get("status") != RunStatus.RUNNING else "retrieve"

    def _after_retrieve(state: GraphState) -> Literal["reproduce", "__end__"]:
        return "__end__" if state.get("status") != RunStatus.RUNNING else "reproduce"

    def _after_reproduce(state: GraphState) -> Literal["investigate", "__end__"]:
        if state.get("status") != RunStatus.RUNNING:
            return "__end__"
        repro = state.get("reproduction")
        if repro is None or not repro.reproduced:
            return "__end__"
        if clock() >= state["deadline"]:
            return "__end__"
        if cfg.max_steps - state.get("steps", 0) < MIN_STEPS_FOR_PATCH_CYCLE:
            return "__end__"
        return "investigate"

    def _after_investigate(state: GraphState) -> Literal["patch", "__end__"]:
        if state.get("status") != RunStatus.RUNNING:
            return "__end__"
        if clock() >= state["deadline"]:
            return "__end__"
        if cfg.max_steps - state.get("steps", 0) < MIN_STEPS_FOR_PATCH_CYCLE:
            return "__end__"
        return "patch"

    def _after_patch(state: GraphState) -> Literal["verify", "patch", "__end__"]:
        if state.get("status") != RunStatus.RUNNING:
            return "__end__"
        if state.get("current_patch") is None:
            if state.get("patch_attempts", 0) >= ctx.effective_max_retries(state):
                return "__end__"
            if clock() >= state["deadline"]:
                return "__end__"
            if cfg.max_steps - state.get("steps", 0) < MIN_STEPS_FOR_PATCH_CYCLE:
                return "__end__"
            return "patch"
        return "verify"

    def _after_verify(state: GraphState) -> Literal["audit", "patch", "__end__"]:
        status = state.get("status")
        if status == RunStatus.VERIFIED:
            return "audit"
        if status != RunStatus.RUNNING:
            return "__end__"
        if state.get("patch_attempts", 0) >= ctx.effective_max_retries(state):
            return "__end__"
        if clock() >= state["deadline"]:
            return "__end__"
        if cfg.max_steps - state.get("steps", 0) < MIN_STEPS_FOR_PATCH_CYCLE:
            return "__end__"
        return "patch"

    def _after_audit(state: GraphState) -> Literal["risk_gate", "__end__"]:
        return "risk_gate" if state.get("status") == RunStatus.VERIFIED else "__end__"

    _ingest = make_ingest_node(ctx)
    _retrieve = make_retrieve_node(ctx)
    _reproduce = make_reproduce_node(ctx)
    _investigate = make_investigate_node(ctx)
    _patch = make_patch_node(ctx)
    _verify = make_verify_node(ctx)
    _audit = make_audit_node(ctx)
    _risk_gate = make_risk_gate_node(ctx)

    def ingest_node(state: GraphState) -> dict[str, Any]:
        return _ingest(state)

    def retrieve_node(state: GraphState) -> dict[str, Any]:
        return _retrieve(state)

    def reproduce_node(state: GraphState) -> dict[str, Any]:
        return _reproduce(state)

    def investigate_node(state: GraphState) -> dict[str, Any]:
        return _investigate(state)

    def patch_node(state: GraphState) -> dict[str, Any]:
        return _patch(state)

    def verify_node(state: GraphState) -> dict[str, Any]:
        return _verify(state)

    def audit_node(state: GraphState) -> dict[str, Any]:
        return _audit(state)

    def risk_gate_node(state: GraphState) -> dict[str, Any]:
        return _risk_gate(state)

    workflow = StateGraph(GraphState)
    workflow.add_node("ingest", ingest_node)
    workflow.add_node("retrieve", retrieve_node)
    workflow.add_node("reproduce", reproduce_node)
    workflow.add_node("investigate", investigate_node)
    workflow.add_node("patch", patch_node)
    workflow.add_node("verify", verify_node)
    workflow.add_node("audit", audit_node)
    workflow.add_node("risk_gate", risk_gate_node)

    workflow.add_edge(START, "ingest")
    workflow.add_conditional_edges("ingest", _after_ingest, {"retrieve": "retrieve", END: END})
    workflow.add_conditional_edges(
        "retrieve", _after_retrieve, {"reproduce": "reproduce", END: END}
    )
    workflow.add_conditional_edges(
        "reproduce", _after_reproduce, {"investigate": "investigate", END: END}
    )
    workflow.add_conditional_edges(
        "investigate", _after_investigate, {"patch": "patch", END: END}
    )
    workflow.add_conditional_edges(
        "patch", _after_patch, {"verify": "verify", "patch": "patch", END: END}
    )
    workflow.add_conditional_edges(
        "verify", _after_verify, {"audit": "audit", "patch": "patch", END: END}
    )
    workflow.add_conditional_edges(
        "audit", _after_audit, {"risk_gate": "risk_gate", END: END}
    )
    workflow.add_edge("risk_gate", END)

    return workflow.compile()


def _finalize_status(
    final_state: Mapping[str, Any],
    budget: BudgetConfig,
    now: float,
    *,
    effective_max_retries: int | None = None,
) -> tuple[RunStatus, str | None]:
    status: RunStatus = final_state.get("status", RunStatus.RUNNING)
    abort_reason: str | None = final_state.get("abort_reason")
    if status != RunStatus.RUNNING:
        return status, abort_reason
    steps = int(final_state.get("steps", 0))
    patch_attempts = int(final_state.get("patch_attempts", 0))
    deadline = float(final_state.get("deadline", now))
    max_retries = (
        effective_max_retries if effective_max_retries is not None else budget.max_patch_retries
    )
    if patch_attempts >= max_retries:
        return (
            RunStatus.MAX_RETRIES_EXCEEDED,
            f"Reached max patch retries ({max_retries})",
        )
    if now >= deadline:
        return (
            RunStatus.BUDGET_EXCEEDED,
            f"Wall-clock budget exceeded ({budget.max_wall_clock_seconds:.0f}s)",
        )
    if budget.max_steps - steps < MIN_STEPS_FOR_PATCH_CYCLE:
        return (
            RunStatus.BUDGET_EXCEEDED,
            f"Step budget exhausted ({steps}/{budget.max_steps} steps used; "
            f"need {MIN_STEPS_FOR_PATCH_CYCLE} remaining)",
        )
    return RunStatus.BUDGET_EXCEEDED, "Graph terminated before reaching verified state"


def run_remediation(
    *,
    report: FailureReport,
    workspace_files: Mapping[str, str],
    router: StructuredLLMClient,
    sandbox: SandboxProvider,
    retriever: CodeRetriever | None = None,
    budget: BudgetConfig | None = None,
    clock: Callable[[], float] = time.monotonic,
    on_event: EventCallback | None = None,
    tracer: RunTracer | None = None,
    run_id: str | None = None,
    flaky_check: bool = False,
    sandbox_provider: str = "docker",
    network_disabled: bool = True,
    verify_command: Sequence[str] | None = None,
    regression_command: Sequence[str] | None = None,
    signing_private_key: str | None = None,
    audit_skip_reason: str | None = None,
    dedup_check: DedupCheckCallback | None = None,
    recent_pr_count_fn: Callable[[str], int] | None = None,
    force: bool = False,
    repo_key: str | None = None,
) -> AgentRunResult:
    cfg = budget or BudgetConfig()
    detected_language = detect_language(workspace_files, verify_command or report.test_command)
    effective_verify_command = (
        list(verify_command) if verify_command else list(report.test_command)
    )
    loaded_policy = load_policy_from_workspace(workspace_files)
    effective_regression_command: list[str] | None = None
    if regression_command:
        effective_regression_command = list(regression_command)
    elif loaded_policy.policy.regression_command:
        effective_regression_command = validate_test_command(
            loaded_policy.policy.regression_command
        )
    effective_max_retries = min(cfg.max_patch_retries, loaded_policy.policy.max_retries)
    active_tracer: RunTracer = tracer or NoOpTracer()
    started_at = clock()
    deadline = started_at + cfg.max_wall_clock_seconds
    compiled = build_graph(
        router=router,
        sandbox=sandbox,
        retriever=retriever,
        budget=cfg,
        clock=clock,
        on_event=on_event,
        tracer=active_tracer,
        flaky_check=flaky_check,
        sandbox_provider=sandbox_provider,
        network_disabled=network_disabled,
        signing_private_key=signing_private_key,
        audit_skip_reason=audit_skip_reason,
        dedup_check=dedup_check,
        recent_pr_count_fn=recent_pr_count_fn,
        force=force,
        repo_key=repo_key,
        run_id=run_id,
    )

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
        "retrieval_diagnostics": None,
        "investigation": None,
        "reproduction": None,
        "reproduction_report": None,
        "repro_command": list(report.test_command),
        "verify_command": effective_verify_command,
        "regression_command": effective_regression_command,
        "current_patch": None,
        "current_diff": "",
        "patched_files": {},
        "verification": None,
        "audit_verdict": None,
        "risk_assessment": None,
        "proof_bundle": None,
        "loaded_policy": loaded_policy,
        "language": detected_language,
        "history": [],
        "usage": [],
        "abort_reason": None,
    }
    try:
        with active_tracer.start_run(
            run_id=run_id or report.fixture_id,
            fixture_id=report.fixture_id,
        ):
            final_state: dict[str, Any] = compiled.invoke(
                initial_state,
                config={"recursion_limit": cfg.max_steps + 2},
            )
            for usage_item in final_state.get("usage", []):
                active_tracer.record_generation(usage_item)
    finally:
        active_tracer.flush()
    now = clock()
    status, abort_reason = _finalize_status(
        final_state, cfg, now, effective_max_retries=effective_max_retries
    )

    return AgentRunResult(
        fixture_id=report.fixture_id,
        status=status,
        steps=int(final_state.get("steps", 0)),
        patch_attempts=int(final_state.get("patch_attempts", 0)),
        elapsed_seconds=max(0.0, now - started_at),
        triage=final_state.get("triage"),
        reproduction=final_state.get("reproduction"),
        final_diff=str(final_state.get("current_diff", "")),
        patched_files=dict(final_state.get("patched_files", {})),
        verification=final_state.get("verification"),
        audit_verdict=final_state.get("audit_verdict"),
        risk_assessment=final_state.get("risk_assessment"),
        proof_bundle=final_state.get("proof_bundle"),
        policy_source=loaded_policy.source,
        history=list(final_state.get("history", [])),
        usage=list(final_state.get("usage", [])),
        retrieval_diagnostics=final_state.get("retrieval_diagnostics"),
        abort_reason=abort_reason,
    )
