from __future__ import annotations

from collections.abc import Callable
from typing import Any

from agent.auditor import audit_patch
from agent.dedup import normalize_repo_key
from agent.languages import LanguageId, get_language_adapter, resolve_npm_test_command
from agent.nodes_prep import (
    MIN_STEPS_FOR_PATCH_CYCLE,
    GraphState,
    NodeContext,
    remaining_sandbox_timeout,
)
from agent.patcher import AnchorTier, PatchApplyError, apply_anchored_edits_with_stats
from agent.prompts import PATCH_SYSTEM, format_patch_prompt
from agent.risk_gate import assess_patch_risk
from agent.router import BudgetExceededError, RouterError
from agent.schemas import (
    AuditVerdict,
    ModelTask,
    PatchAttemptRecord,
    PatchProposal,
    ProofBundle,
    RiskLevel,
    RunStatus,
    VerificationResult,
)
from agent.test_reports import detect_report_format, verify_test_report_parity
from integrations.proof_bundle import build_proof_bundle


def make_patch_node(ctx: NodeContext) -> Callable[[GraphState], dict[str, Any]]:
    def patch_node(state: GraphState) -> dict[str, Any]:
        reproduction = state.get("reproduction")
        if reproduction is None or not reproduction.reproduced:
            return {
                "status": RunStatus.REPRODUCTION_FAILED,
                "abort_reason": "Refusing to generate patch before exact failure reproduction",
            }

        budget_error = ctx.check_entry_budget(
            state, min_steps_remaining=MIN_STEPS_FOR_PATCH_CYCLE
        )
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        attempts = state.get("patch_attempts", 0)
        eff_max_retries = ctx.effective_max_retries(state)
        if attempts >= eff_max_retries:
            return {
                "status": RunStatus.MAX_RETRIES_EXCEEDED,
                "abort_reason": f"Reached max patch retries ({eff_max_retries})",
            }

        steps = state.get("steps", 0) + 1
        attempt_num = attempts + 1
        ctx.emit("node.started", {"node": "patch", "step": steps, "attempt": attempt_num})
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
        lang: LanguageId = state.get("language", "python")
        prompt = format_patch_prompt(
            state["report"],
            triage,
            reproduction,
            state.get("retrieved_files", []),
            history,
            language=lang,
            investigation=state.get("investigation"),
        )

        try:
            response = ctx.router.generate_structured(
                ModelTask.PATCH,
                system_instruction=PATCH_SYSTEM,
                prompt=prompt,
                schema=PatchProposal,
                deadline=state["deadline"],
            )
        except BudgetExceededError as exc:
            ctx.emit(
                "node.completed",
                {"node": "patch", "step": steps, "attempt": attempt_num, "ok": False},
            )
            return {
                "steps": steps,
                "patch_attempts": attempt_num,
                "status": RunStatus.BUDGET_EXCEEDED,
                "abort_reason": str(exc),
            }
        except RouterError as exc:
            ctx.emit(
                "node.completed",
                {"node": "patch", "step": steps, "attempt": attempt_num, "ok": False},
            )
            return {
                "steps": steps,
                "patch_attempts": attempt_num,
                "status": RunStatus.PATCH_FAILED,
                "abort_reason": f"Patch generation failed: {exc}",
            }

        usage.append(response.usage)
        proposal = response.parsed
        loaded_policy = state["loaded_policy"]
        anchor_tiers: dict[AnchorTier, int] = {}
        try:
            patched_files, unified_diff, anchor_tiers = apply_anchored_edits_with_stats(
                state["workspace_files"],
                proposal.edits,
                get_language_adapter(lang),
                loaded_policy.policy,
            )
        except PatchApplyError as exc:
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
            ctx.emit(
                "node.completed",
                {
                    "node": "patch",
                    "step": steps,
                    "attempt": attempt_num,
                    "ok": False,
                    "retryable": exc.retryable,
                    "error": str(exc),
                },
            )
            if exc.retryable and attempt_num < eff_max_retries:
                return {
                    "steps": steps,
                    "patch_attempts": attempt_num,
                    "usage": usage,
                    "history": history,
                    "current_patch": None,
                    "current_diff": "",
                    "patched_files": {},
                    "verification": None,
                }
            return {
                "steps": steps,
                "patch_attempts": attempt_num,
                "usage": usage,
                "history": history,
                "status": RunStatus.PATCH_FAILED,
                "abort_reason": str(exc),
            }

        ctx.emit(
            "node.completed",
            {
                "node": "patch",
                "step": steps,
                "attempt": attempt_num,
                "ok": True,
                "files": sorted(patched_files),
                "anchor_tiers": anchor_tiers,
                "rationale": proposal.rationale,
            },
        )
        return {
            "steps": steps,
            "patch_attempts": attempt_num,
            "usage": usage,
            "current_patch": proposal,
            "current_diff": unified_diff,
            "patched_files": patched_files,
        }

    return patch_node


def make_verify_node(ctx: NodeContext) -> Callable[[GraphState], dict[str, Any]]:
    def verify_node(state: GraphState) -> dict[str, Any]:
        budget_error = ctx.check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = state.get("steps", 0) + 1
        ctx.emit("node.started", {"node": "verify", "step": steps})
        proposal = state.get("current_patch")
        if proposal is None:
            return {
                "steps": steps,
                "status": RunStatus.PATCH_FAILED,
                "abort_reason": "Missing patch proposal before verify",
            }

        merged_files = dict(state["workspace_files"])
        merged_files.update(state.get("patched_files", {}))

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

        verify_cmd = resolve_npm_test_command(state["verify_command"], merged_files)
        result = ctx.sandbox.run(merged_files, verify_cmd, timeout_seconds=timeout)
        targeted_exit_ok = result.exit_code == 0 and not result.timed_out
        verify_stderr = result.stderr
        verify_fmt = detect_report_format(verify_cmd)
        repro_report = state.get("reproduction_report")
        verified_test_count: int | None = None

        if targeted_exit_ok and (verify_fmt is not None or result.report_missing):
            if result.report_missing or result.test_report is None:
                targeted_passed = False
                parity_note = (
                    "REPORT_MISSING: Missing or malformed structured test report "
                    "(exit code alone is not proof that tests ran)"
                )
                verify_stderr = (
                    f"{verify_stderr}\n{parity_note}".strip() if verify_stderr else parity_note
                )
            else:
                same_cmd = state.get("repro_command") == verify_cmd
                parity_ok, parity_reasons = verify_test_report_parity(
                    repro_report,
                    result.test_report,
                    require_baseline_failure=(
                        repro_report is not None and bool(repro_report.failed_ids)
                    ),
                    strict_skip_count=same_cmd,
                )
                targeted_passed = parity_ok
                if not parity_ok:
                    parity_note = "TEST_PARITY_FAILED: " + "; ".join(parity_reasons)
                    verify_stderr = (
                        f"{verify_stderr}\n{parity_note}".strip()
                        if verify_stderr
                        else parity_note
                    )
                else:
                    verified_test_count = result.test_report.passed
        else:
            targeted_passed = targeted_exit_ok

        raw_reg_cmd = state.get("regression_command")
        reg_cmd = resolve_npm_test_command(raw_reg_cmd, merged_files) if raw_reg_cmd else None
        reg_fmt = detect_report_format(reg_cmd) if reg_cmd else None
        regression_passed: bool | None = None
        regression_exit_code: int | None = None
        regression_stdout = ""
        regression_stderr = ""
        regression_timed_out = False
        regression_failed = False

        if targeted_passed and reg_cmd:
            if reg_cmd == verify_cmd:
                regression_passed = True
                regression_exit_code = 0
            else:
                try:
                    reg_timeout = remaining_sandbox_timeout(
                        state["deadline"], ctx.clock, ctx.budget.sandbox_timeout_seconds
                    )
                except BudgetExceededError as exc:
                    return {
                        "steps": steps,
                        "status": RunStatus.BUDGET_EXCEEDED,
                        "abort_reason": str(exc),
                    }
                reg_result = ctx.sandbox.run(
                    merged_files, reg_cmd, timeout_seconds=reg_timeout
                )
                regression_exit_code = reg_result.exit_code
                regression_stdout = reg_result.stdout
                regression_stderr = reg_result.stderr
                regression_timed_out = reg_result.timed_out
                reg_exit_ok = reg_result.exit_code == 0 and not reg_result.timed_out
                if reg_exit_ok and (reg_fmt is not None or reg_result.report_missing):
                    if reg_result.report_missing or reg_result.test_report is None:
                        regression_passed = False
                        reg_note = (
                            "REPORT_MISSING: Stage 2 regression run missing or malformed "
                            "structured test report"
                        )
                        regression_stderr = (
                            f"{regression_stderr}\n{reg_note}".strip()
                            if regression_stderr
                            else reg_note
                        )
                    else:
                        reg_ok, reg_reasons = verify_test_report_parity(
                            repro_report,
                            reg_result.test_report,
                            require_baseline_failure=(
                                repro_report is not None and bool(repro_report.failed_ids)
                            ),
                            strict_skip_count=False,
                        )
                        regression_passed = reg_ok
                        if not reg_ok:
                            reg_note = "TEST_PARITY_FAILED: " + "; ".join(reg_reasons)
                            regression_stderr = (
                                f"{regression_stderr}\n{reg_note}".strip()
                                if regression_stderr
                                else reg_note
                            )
                        else:
                            verified_test_count = reg_result.test_report.passed
                else:
                    regression_passed = reg_exit_ok
                regression_failed = not regression_passed

        unverified_report = (verify_fmt is None) or (
            reg_cmd is not None and reg_cmd != verify_cmd and reg_fmt is None
        )
        passed = targeted_passed and (regression_passed is not False)
        verification = VerificationResult(
            passed=passed,
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=verify_stderr,
            timed_out=result.timed_out,
            regression_passed=regression_passed,
            regression_command=list(reg_cmd) if reg_cmd else None,
            regression_exit_code=regression_exit_code,
            regression_stdout=regression_stdout,
            regression_stderr=regression_stderr,
            regression_timed_out=regression_timed_out,
            regression_failed=regression_failed,
            verified_test_count=verified_test_count,
            unverified_report=unverified_report,
        )
        history = list(state.get("history", []))
        history.append(
            PatchAttemptRecord(
                attempt=state.get("patch_attempts", 0),
                proposal=proposal,
                unified_diff=state.get("current_diff", ""),
                verification_passed=passed,
                verify_stdout=result.stdout,
                verify_stderr=verify_stderr,
                timed_out=result.timed_out or regression_timed_out,
                regression_failed=regression_failed,
                regression_stdout=regression_stdout,
                regression_stderr=regression_stderr,
            )
        )
        ctx.emit(
            "node.completed",
            {
                "node": "verify",
                "step": steps,
                "passed": passed,
                "targeted_passed": targeted_passed,
                "exit_code": result.exit_code,
                "timed_out": result.timed_out or regression_timed_out,
                "regression_passed": regression_passed,
                "regression_failed": regression_failed,
                "regression_exit_code": regression_exit_code,
                **(
                    {"verified_test_count": verified_test_count}
                    if verified_test_count is not None
                    else {}
                ),
            },
        )
        updates: dict[str, Any] = {
            "steps": steps,
            "verification": verification,
            "history": history,
        }
        if passed:
            updates["status"] = RunStatus.VERIFIED
        return updates

    return verify_node


def make_audit_node(ctx: NodeContext) -> Callable[[GraphState], dict[str, Any]]:
    def audit_node(state: GraphState) -> dict[str, Any]:
        budget_error = ctx.check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = state.get("steps", 0) + 1
        ctx.emit("node.started", {"node": "audit", "step": steps})
        loaded_policy = state["loaded_policy"]
        usage = list(state.get("usage", []))

        if ctx.audit_skip_reason is not None or not loaded_policy.policy.enable_cross_model_audit:
            reason = ctx.audit_skip_reason or "Cross-model audit disabled by policy"
            verdict = AuditVerdict(
                approved=True,
                severity="LOW",
                findings=[],
                auditor_provider="none",
                auditor_model="none",
                skipped=True,
                skip_reason=reason,
            )
            ctx.emit(
                "node.completed",
                {
                    "node": "audit",
                    "step": steps,
                    "ok": True,
                    "skipped": True,
                    "skip_reason": verdict.skip_reason,
                },
            )
            return {"steps": steps, "audit_verdict": verdict}

        lang: LanguageId = state.get("language", "python")
        verdict, audit_usage = audit_patch(
            router=ctx.router,
            report=state["report"],
            triage=state.get("triage"),
            reproduction=state.get("reproduction"),
            unified_diff=state.get("current_diff", ""),
            usage=usage,
            deadline=state["deadline"],
            language_name=get_language_adapter(lang).display_name,
        )
        if audit_usage is not None:
            usage.append(audit_usage)

        ctx.emit(
            "node.completed",
            {
                "node": "audit",
                "step": steps,
                "ok": not verdict.skipped,
                "approved": verdict.approved,
                "severity": verdict.severity,
                "auditor_provider": verdict.auditor_provider,
                "auditor_model": verdict.auditor_model,
                "skipped": verdict.skipped,
                "skip_reason": verdict.skip_reason,
                "findings_count": len(verdict.findings),
            },
        )
        return {"steps": steps, "audit_verdict": verdict, "usage": usage}

    return audit_node


def make_risk_gate_node(ctx: NodeContext) -> Callable[[GraphState], dict[str, Any]]:
    def risk_gate_node(state: GraphState) -> dict[str, Any]:
        budget_error = ctx.check_entry_budget(state)
        if budget_error:
            return {"status": RunStatus.BUDGET_EXCEEDED, "abort_reason": budget_error}

        steps = state.get("steps", 0) + 1
        ctx.emit("node.started", {"node": "risk_gate", "step": steps})
        patched_files = state.get("patched_files", {})
        loaded_policy = state["loaded_policy"]
        audit_verdict = state.get("audit_verdict")
        current_diff = state.get("current_diff", "")
        verification = state.get("verification")
        assessment = assess_patch_risk(
            current_diff,
            list(patched_files.keys()),
            policy=loaded_policy.policy,
            policy_warnings=loaded_policy.warnings,
            audit_verdict=audit_verdict,
            unverified_report=(
                verification.unverified_report if verification is not None else False
            ),
        )
        if ctx.recent_pr_count_fn is not None:
            effective_repo_key = normalize_repo_key(ctx.repo_key or state["report"].fixture_id)
            recent_pr_count = ctx.recent_pr_count_fn(effective_repo_key)
            pr_limit = loaded_policy.policy.max_prs_per_day
            if recent_pr_count >= pr_limit:
                cb_reason = (
                    f"PR circuit breaker tripped: {recent_pr_count}/{pr_limit} "
                    "automated PRs in last 24h"
                )
                assessment = assessment.model_copy(
                    update={
                        "level": RiskLevel.HIGH,
                        "reasons": [*assessment.reasons, cb_reason],
                    }
                )
        next_status = (
            RunStatus.AWAITING_APPROVAL
            if assessment.level == RiskLevel.HIGH
            else RunStatus.READY_FOR_PR
        )

        proof_bundle: ProofBundle | None = None
        reproduction = state.get("reproduction")
        if reproduction is not None and verification is not None:
            effective_verdict = audit_verdict or AuditVerdict(
                approved=True,
                severity="LOW",
                findings=[],
                auditor_provider="none",
                auditor_model="none",
                skipped=True,
                skip_reason="Audit verdict unavailable",
            )
            proof_bundle = build_proof_bundle(
                repro_command=state.get("repro_command") or state["report"].test_command,
                verify_command=state["verify_command"],
                reproduction=reproduction,
                verification=verification,
                unified_diff=current_diff,
                loaded_policy=loaded_policy,
                risk_assessment=assessment,
                audit_verdict=effective_verdict,
                steps_used=steps,
                max_steps=ctx.budget.max_steps,
                patch_attempts=state.get("patch_attempts", 0),
                elapsed_seconds=max(0.0, ctx.clock() - state["started_at"]),
                usage=state.get("usage", []),
                sandbox_provider=ctx.sandbox_provider,
                network_disabled=ctx.network_disabled,
                signing_private_key=ctx.signing_private_key,
            )

        ctx.emit(
            "risk_gate.evaluated",
            {
                "node": "risk_gate",
                "step": steps,
                "level": assessment.level.value,
                "status": next_status.value,
                "reasons": assessment.reasons,
                "files_touched": assessment.files_touched,
                "lines_added": assessment.lines_added,
                "lines_deleted": assessment.lines_deleted,
                "policy_source": loaded_policy.source,
                "audit_severity": audit_verdict.severity if audit_verdict else None,
                "proof_bundle_sha256": proof_bundle.bundle_sha256 if proof_bundle else None,
            },
        )
        return {
            "steps": steps,
            "risk_assessment": assessment,
            "proof_bundle": proof_bundle,
            "status": next_status,
        }

    return risk_gate_node
