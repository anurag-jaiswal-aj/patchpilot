from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from agent.dedup import normalize_repo_key
from agent.graph import BudgetConfig, run_remediation
from agent.languages import detect_language, get_language_adapter
from agent.policy import load_policy_from_workspace
from agent.schemas import FailureReport, RiskLevel, RunStatus
from agent.workspace import capture_failure_trace
from cli import load_fixture
from db.runs import FingerprintCheckResult
from integrations.github_pr import parse_github_pr_url
from observability.langfuse_tracer import build_tracer
from routes.deps import AppContext, build_default_retriever, default_sandbox, scrub_secrets

logger = logging.getLogger(__name__)


async def execute_run(
    ctx: AppContext,
    run_id: str,
    *,
    fixture_dir: Path | None = None,
    repo_url: str | None = None,
    ref: str | None = None,
    test_command: list[str] | None = None,
    regression_command: list[str] | None = None,
    hybrid: bool = False,
    flaky_check: bool = False,
    force: bool = False,
    byok_gemini_key: str | None = None,
    byok_groq_key: str | None = None,
    is_byok_run: bool = False,
    allow_open_pr: bool = True,
) -> None:
    loop = asyncio.get_running_loop()
    secrets_to_scrub = (byok_gemini_key, byok_groq_key)
    target_label = fixture_dir.name if fixture_dir is not None else (repo_url or "unknown")
    ctx.repo.update_run(run_id, status=RunStatus.RUNNING)
    ctx.persist_and_broadcast(loop, run_id, "run.started", {"fixture": target_label})

    try:
        key_overrides: dict[str, object] = {}
        if is_byok_run:
            # Hard isolation: NEVER fall back to server LLM keys or GITHUB_TOKEN for BYOK runs.
            key_overrides["gemini_api_key"] = (
                SecretStr(byok_gemini_key) if byok_gemini_key else None
            )
            key_overrides["groq_api_key"] = (
                SecretStr(byok_groq_key) if byok_groq_key else None
            )
            key_overrides["github_token"] = None
        else:
            if byok_gemini_key:
                key_overrides["gemini_api_key"] = SecretStr(byok_gemini_key)
            if byok_groq_key:
                key_overrides["groq_api_key"] = SecretStr(byok_groq_key)
        run_settings = ctx.cfg.model_copy(update=key_overrides) if key_overrides else ctx.cfg
        audit_skip_reason = (
            "BYOK run: secondary provider key not supplied; server keys isolated"
            if is_byok_run and not byok_groq_key
            else None
        )

        active_router = ctx.llm_router or ctx.router_factory(run_settings)
        active_sandbox = ctx.sandbox or default_sandbox(run_settings)
        active_retriever = ctx.retriever or build_default_retriever(run_settings, hybrid=hybrid)
        active_tracer = ctx.tracer or build_tracer(run_settings)
        budget = BudgetConfig.from_settings(run_settings)

        effective_verify_command: list[str] | None = test_command
        if fixture_dir is not None:
            report, workspace_files = load_fixture(fixture_dir)
            if test_command is not None:
                report = report.model_copy(update={"test_command": test_command})
        else:
            assert repo_url is not None
            loaded_ws = await ctx.fetcher(repo_url, ref=ref)
            workspace_files = loaded_ws.files
            if test_command is not None:
                effective_cmd = test_command
            else:
                detected = detect_language(workspace_files)
                effective_cmd = get_language_adapter(detected).default_test_command(
                    workspace_files
                )
            effective_verify_command = effective_cmd
            captured, _cap_res = await asyncio.to_thread(
                capture_failure_trace,
                workspace_files,
                effective_cmd,
                active_sandbox,
                timeout_seconds=run_settings.sandbox_timeout_seconds,
            )
            if captured is None:
                abort_msg = "Test command passed; no failing tests to remediate."
                ctx.repo.update_run(
                    run_id,
                    status=RunStatus.NO_FAILURE,
                    abort_reason=abort_msg,
                )
                ctx.persist_and_broadcast(
                    loop,
                    run_id,
                    "run.completed",
                    {
                        "status": RunStatus.NO_FAILURE.value,
                        "steps": 0,
                        "patch_attempts": 0,
                        "elapsed_seconds": 0.0,
                        "risk_level": None,
                        "audit_severity": None,
                        "proof_bundle_sha256": None,
                        "pr_url": None,
                        "abort_reason": abort_msg,
                    },
                )
                return
            report = FailureReport(
                fixture_id=loaded_ws.repo_id,
                raw_trace=captured,
                test_command=effective_cmd,
            )

        def _on_graph_event(ev_type: str, payload: dict[str, Any]) -> None:
            ctx.persist_and_broadcast(loop, run_id, ev_type, payload)

        effective_repo_key = normalize_repo_key(repo_url or report.fixture_id)

        def _dedup_check(
            fp: str,
            rk: str,
            cmd_text: str,
            rid: str,
            win_min: int,
            is_forced: bool,
        ) -> FingerprintCheckResult:
            return ctx.repo.check_and_record_fingerprint(
                fp,
                repo_key=rk,
                test_command=cmd_text,
                run_id=rid,
                window_minutes=win_min,
                force=is_forced,
            )

        def _recent_pr_count(rk: str) -> int:
            return ctx.repo.count_recent_prs(rk, hours=24)

        signing_key_val = (
            run_settings.patchpilot_signing_private_key.get_secret_value()
            if run_settings.patchpilot_signing_private_key
            else None
        )

        result = await asyncio.to_thread(
            run_remediation,
            report=report,
            workspace_files=workspace_files,
            router=active_router,
            sandbox=active_sandbox,
            retriever=active_retriever,
            budget=budget,
            on_event=_on_graph_event,
            tracer=active_tracer,
            run_id=run_id,
            flaky_check=flaky_check,
            sandbox_provider=run_settings.sandbox_provider,
            network_disabled=(run_settings.sandbox_provider != "ci_runner"),
            verify_command=effective_verify_command,
            regression_command=regression_command,
            signing_private_key=signing_key_val,
            audit_skip_reason=audit_skip_reason,
            dedup_check=_dedup_check,
            recent_pr_count_fn=_recent_pr_count,
            force=force,
            repo_key=effective_repo_key,
        )

        risk_level = result.risk_assessment.level if result.risk_assessment else None
        risk_reasons = [
            scrub_secrets(r, secrets_to_scrub)
            for r in (result.risk_assessment.reasons if result.risk_assessment else [])
        ]
        abort_reason = (
            scrub_secrets(result.abort_reason, secrets_to_scrub)
            if result.abort_reason
            else None
        )
        usage_json = [u.model_dump(mode="json") for u in result.usage]
        proof_bundle_json = (
            result.proof_bundle.model_dump(mode="json")
            if result.proof_bundle is not None
            else None
        )

        updated = ctx.repo.update_run(
            run_id,
            status=result.status,
            risk_level=risk_level,
            risk_reasons=risk_reasons,
            final_diff=result.final_diff,
            patched_files=result.patched_files,
            proof_bundle_json=proof_bundle_json,
            abort_reason=abort_reason,
            usage_json=usage_json,
        )
        assert updated is not None

        final_status = result.status
        pr_url: str | None = None
        if result.status == RunStatus.READY_FOR_PR:
            if not allow_open_pr:
                ctx.persist_and_broadcast(
                    loop,
                    run_id,
                    "pr.skipped_byok",
                    {
                        "reason": (
                            "Unauthenticated BYOK runs cannot open Pull Requests "
                            "using host GitHub credentials."
                        )
                    },
                )
            else:
                loaded_policy = load_policy_from_workspace(workspace_files)
                recent_prs = ctx.repo.count_recent_prs(effective_repo_key, hours=24)
                pr_limit = loaded_policy.policy.max_prs_per_day
                if recent_prs >= pr_limit:
                    cb_reason = (
                        f"PR circuit breaker tripped: {recent_prs}/{pr_limit} "
                        "automated PRs in last 24h"
                    )
                    updated_reasons = [*risk_reasons, cb_reason]
                    ctx.repo.update_run(
                        run_id,
                        status=RunStatus.AWAITING_APPROVAL,
                        risk_level=RiskLevel.HIGH,
                        risk_reasons=updated_reasons,
                    )
                    final_status = RunStatus.AWAITING_APPROVAL
                    risk_level = RiskLevel.HIGH
                    ctx.persist_and_broadcast(
                        loop,
                        run_id,
                        "pr.circuit_breaker",
                        {
                            "repo_key": effective_repo_key,
                            "recent_prs": recent_prs,
                            "limit": pr_limit,
                            "reason": cb_reason,
                        },
                    )
                else:
                    pr_result = await ctx.publisher.open_draft_pr(
                        updated,
                        patched_files=result.patched_files,
                        base_branch=run_settings.github_base_branch,
                    )
                    if not pr_result.dry_run:
                        pr_url = pr_result.pr_url
                        ctx.repo.record_pr_opened(
                            effective_repo_key,
                            run_id=run_id,
                            pr_url=pr_url,
                        )
                        if pr_url:
                            try:
                                pr_owner, pr_repo, pr_num = parse_github_pr_url(pr_url)
                                ctx.repo.upsert_pr_outcome(
                                    run_id=run_id,
                                    repo=f"{pr_owner}/{pr_repo}",
                                    pr_number=pr_num,
                                    pr_url=pr_url,
                                    pr_state="OPEN",
                                    is_draft=True,
                                    merged=False,
                                    bot_commit_sha=pr_result.bot_commit_sha,
                                    head_commit_sha=pr_result.bot_commit_sha,
                                )
                            except ValueError:
                                pass
                        ctx.repo.transition_status(
                            run_id,
                            expected_statuses=[RunStatus.READY_FOR_PR],
                            new_status=RunStatus.PR_OPENED,
                            pr_url=pr_url,
                        )
                        final_status = RunStatus.PR_OPENED
                        ctx.persist_and_broadcast(
                            loop,
                            run_id,
                            "pr.opened",
                            {
                                "pr_url": pr_url,
                                "branch": pr_result.branch,
                                "title": pr_result.title,
                                "dry_run": False,
                            },
                        )
                    else:
                        ctx.persist_and_broadcast(
                            loop,
                            run_id,
                            "pr.dry_run",
                            {
                                "branch": pr_result.branch,
                                "title": pr_result.title,
                                "dry_run": True,
                                "reason": pr_result.reason,
                            },
                        )

        ctx.persist_and_broadcast(
            loop,
            run_id,
            "run.completed",
            {
                "status": final_status.value,
                "steps": result.steps,
                "patch_attempts": result.patch_attempts,
                "elapsed_seconds": round(result.elapsed_seconds, 3),
                "risk_level": risk_level.value if risk_level else None,
                "audit_severity": (
                    result.audit_verdict.severity if result.audit_verdict else None
                ),
                "proof_bundle_sha256": (
                    result.proof_bundle.bundle_sha256 if result.proof_bundle else None
                ),
                "pr_url": pr_url,
                "abort_reason": abort_reason,
            },
        )
    except Exception as exc:
        safe_error = scrub_secrets(f"{type(exc).__name__}: {exc}", secrets_to_scrub)
        logger.error("Unhandled error in remediation run %s: %s", run_id, safe_error)
        ctx.repo.update_run(
            run_id,
            status=RunStatus.FAILED,
            abort_reason=safe_error,
        )
        ctx.persist_and_broadcast(
            loop,
            run_id,
            "run.failed",
            {"status": RunStatus.FAILED.value, "error": safe_error},
        )
