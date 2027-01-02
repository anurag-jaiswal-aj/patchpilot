from __future__ import annotations

import asyncio
import os
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, SecretStr

from action_grade_pr import execute_grade_pr
from agent.dedup import normalize_repo_key
from agent.graph import BudgetConfig, run_remediation
from agent.languages import detect_language, resolve_npm_test_command, validate_test_command
from agent.policy import load_policy_from_workspace
from agent.router import LLMRouter, StructuredLLMClient
from agent.schemas import AgentRunResult, FailureReport, ProofBundle, RunStatus
from agent.workspace import capture_failure_trace, load_workspace
from config import Settings
from db.runs import RunRecord
from integrations.github_pr import GitHubPRPublisher, PRPublisher
from integrations.proof_bundle import render_proof_card_markdown
from observability.langfuse_tracer import build_tracer
from sandbox.base import SandboxProvider
from sandbox.ci_runner_impl import TARGET_PYTHON_ENV, _detect_git_root
from sandbox.deps import extract_dependency_plan, requires_ci_runner_for_node
from sandbox.docker_impl import DockerSandboxProvider
from sandbox.factory import build_sandbox_provider

_DIFF_PREVIEW_MAX_CHARS = 16_000
_DEFAULT_PATCH_REL_PATH = ".patchpilot/remediation.patch"
_ZERO_EXIT_STATUSES = frozenset(
    {
        "NO_FAILURE",
        RunStatus.READY_FOR_PR.value,
        RunStatus.PR_OPENED.value,
        RunStatus.AWAITING_APPROVAL.value,
        RunStatus.FLAKY_TEST.value,
    }
)


class ActionInputs(BaseModel):
    model_config = ConfigDict(frozen=True)

    mode: Literal["repair", "grade-pr"] = "repair"
    fail_on_needs_approval: bool = False
    pr_number: str = ""
    gemini_api_key: SecretStr | None = None
    groq_api_key: SecretStr | None = None
    github_token: SecretStr | None = None
    test_command: str = "pytest -q"
    regression_command: str = ""
    failure_log: str = ""
    base_branch: str = "main"
    flaky_check: bool = True
    open_pr: bool = True
    require_network_isolation: bool = False
    control_plane_url: str = ""
    control_plane_token: SecretStr | None = None
    sandbox: Literal["auto", "docker", "vercel", "ci_runner"] = "auto"
    working_directory: str = "."
    python_bin: str = ""
    github_repository: str = ""
    github_workspace: Path = Path(".")
    github_output: Path | None = None
    github_step_summary: Path | None = None


def _parse_bool(raw: str | None, *, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def resolve_base_branch(env: Mapping[str, str]) -> str:
    explicit = env.get("INPUT_BASE_BRANCH", "").strip()
    if explicit:
        return explicit
    base_ref = env.get("GITHUB_BASE_REF", "").strip()
    if base_ref:
        return base_ref
    ref_type = env.get("GITHUB_REF_TYPE", "").strip().lower()
    ref_name = env.get("GITHUB_REF_NAME", "").strip()
    if ref_name and ref_type in {"", "branch"}:
        return ref_name
    return "main"


def _resolve_working_dir(workspace_root: Path, rel_input: str) -> Path:
    root = workspace_root.resolve()
    cleaned = rel_input.strip() or "."
    candidate = (root / cleaned).resolve()
    if candidate != root and not candidate.is_relative_to(root):
        raise ValueError(f"working-directory escapes GITHUB_WORKSPACE: {rel_input!r}")
    if not candidate.is_dir():
        raise FileNotFoundError(f"working-directory does not exist: {candidate}")
    return candidate


def parse_action_inputs(env: Mapping[str, str] | None = None) -> ActionInputs:
    source = os.environ if env is None else env
    raw_mode = (source.get("INPUT_MODE") or "repair").strip().lower()
    if raw_mode not in {"repair", "grade-pr"}:
        raise ValueError(f"Unsupported mode input: {raw_mode!r}")
    mode_literal: Literal["repair", "grade-pr"] = (
        "grade-pr" if raw_mode == "grade-pr" else "repair"
    )
    raw_sandbox = (source.get("INPUT_SANDBOX") or "auto").strip().lower()
    if raw_sandbox not in {"auto", "docker", "vercel", "ci_runner"}:
        raise ValueError(f"Unsupported sandbox input: {raw_sandbox!r}")
    sandbox_literal: Literal["auto", "docker", "vercel", "ci_runner"] = (
        "auto"
        if raw_sandbox == "auto"
        else (
            "docker"
            if raw_sandbox == "docker"
            else ("vercel" if raw_sandbox == "vercel" else "ci_runner")
        )
    )

    gemini_key = source.get("INPUT_GEMINI_API_KEY") or source.get("GEMINI_API_KEY") or ""
    groq_key = source.get("INPUT_GROQ_API_KEY") or source.get("GROQ_API_KEY") or ""
    gh_token = source.get("INPUT_GITHUB_TOKEN") or source.get("GITHUB_TOKEN") or ""
    cp_url = (source.get("INPUT_CONTROL_PLANE_URL") or "").strip().rstrip("/")
    cp_token = (source.get("INPUT_CONTROL_PLANE_TOKEN") or "").strip()
    python_bin = (
        source.get("INPUT_PYTHON_BIN") or source.get(TARGET_PYTHON_ENV) or ""
    ).strip()

    gh_output = source.get("GITHUB_OUTPUT", "").strip()
    gh_summary = source.get("GITHUB_STEP_SUMMARY", "").strip()
    gh_workspace = source.get("GITHUB_WORKSPACE", ".").strip() or "."

    return ActionInputs(
        mode=mode_literal,
        fail_on_needs_approval=_parse_bool(
            source.get("INPUT_FAIL_ON_NEEDS_APPROVAL"), default=False
        ),
        pr_number=(source.get("INPUT_PR_NUMBER") or "").strip(),
        gemini_api_key=SecretStr(gemini_key) if gemini_key else None,
        groq_api_key=SecretStr(groq_key) if groq_key else None,
        github_token=SecretStr(gh_token) if gh_token else None,
        test_command=(source.get("INPUT_TEST_COMMAND") or "pytest -q").strip() or "pytest -q",
        regression_command=(source.get("INPUT_REGRESSION_COMMAND") or "").strip(),
        failure_log=(source.get("INPUT_FAILURE_LOG") or "").strip(),
        base_branch=resolve_base_branch(source),
        flaky_check=_parse_bool(source.get("INPUT_FLAKY_CHECK"), default=True),
        open_pr=_parse_bool(source.get("INPUT_OPEN_PR"), default=True),
        require_network_isolation=_parse_bool(
            source.get("INPUT_REQUIRE_NETWORK_ISOLATION")
            or source.get("PATCHPILOT_REQUIRE_NETWORK_ISOLATION"),
            default=False,
        ),
        control_plane_url=cp_url,
        control_plane_token=SecretStr(cp_token) if cp_token else None,
        sandbox=sandbox_literal,
        working_directory=(source.get("INPUT_WORKING_DIRECTORY") or ".").strip() or ".",
        python_bin=python_bin,
        github_repository=(source.get("GITHUB_REPOSITORY") or "").strip(),
        github_workspace=Path(gh_workspace),
        github_output=Path(gh_output) if gh_output else None,
        github_step_summary=Path(gh_summary) if gh_summary else None,
    )


def _write_github_outputs(path: Path | None, outputs: Mapping[str, str]) -> None:
    if path is None:
        return
    lines: list[str] = []
    for key, raw_value in outputs.items():
        value = raw_value.replace("\r", " ").replace("\n", " ").strip()
        lines.append(f"{key}={value}\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.writelines(lines)


def _write_step_summary(path: Path | None, markdown: str) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(markdown.rstrip() + "\n")


def _clip_diff(diff: str, limit: int = _DIFF_PREVIEW_MAX_CHARS) -> str:
    stripped = diff.strip()
    if len(stripped) <= limit:
        return stripped
    return f"{stripped[:limit]}\n... [diff truncated for summary preview]"


def _write_patch_artifact(working_dir: Path, diff: str) -> str:
    target = (working_dir / _DEFAULT_PATCH_REL_PATH).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(diff, encoding="utf-8")
    return str(target)


def _build_run_record(
    *,
    run_id: str,
    repo_id: str,
    repo_url: str,
    status: RunStatus,
    result: AgentRunResult,
) -> RunRecord:
    now = datetime.now(UTC)
    return RunRecord(
        id=run_id,
        status=status,
        fixture_id=repo_id,
        repo_url=repo_url or None,
        risk_level=result.risk_assessment.level if result.risk_assessment else None,
        risk_reasons=list(result.risk_assessment.reasons) if result.risk_assessment else [],
        final_diff=result.final_diff,
        patched_files=dict(result.patched_files),
        proof_bundle_json=(
            result.proof_bundle.model_dump(mode="json") if result.proof_bundle else None
        ),
        abort_reason=result.abort_reason,
        usage_json=[item.model_dump(mode="json") for item in result.usage],
        created_at=now,
        updated_at=now,
    )


def _render_job_summary(
    *,
    status: str,
    repo_id: str,
    risk_level: str,
    pr_url: str,
    patch_path: str,
    abort_reason: str | None,
    proof_bundle: ProofBundle | None,
    final_diff: str,
    pr_error: str | None = None,
) -> str:
    lines = [
        f"## PatchPilot Remediation Summary — `{status}`",
        "",
        f"- **Repository:** `{repo_id}`",
        f"- **Risk Level:** `{risk_level or 'N/A'}`",
    ]
    if pr_url:
        lines.append(f"- **Draft PR:** {pr_url}")
    if patch_path:
        lines.append(f"- **Patch Artifact:** `{patch_path}`")
    if abort_reason:
        lines.append(f"- **Reason:** {abort_reason}")
    if pr_error:
        lines.append(f"- **Draft PR Warning:** {pr_error}")
    if proof_bundle is not None:
        lines.extend(["", render_proof_card_markdown(proof_bundle)])
    if status == RunStatus.AWAITING_APPROVAL.value and final_diff.strip():
        lines.extend(
            [
                "",
                "### Manual Review Required (`HIGH` Risk)",
                "",
                "No PR was opened automatically. Review the verified diff below "
                "or apply the saved `.patch` artifact.",
                "",
                "```diff",
                _clip_diff(final_diff),
                "```",
            ]
        )
    return "\n".join(lines)


def count_recent_patchpilot_prs(
    repo_slug: str,
    token: str,
    *,
    hours: int = 24,
    client: httpx.Client | None = None,
    now: datetime | None = None,
) -> int:
    normalized = normalize_repo_key(repo_slug)
    if "/" not in normalized:
        raise ValueError(f"Invalid GitHub repository slug: {repo_slug!r}")
    owner, repo_name = normalized.split("/", 1)
    url = (
        f"https://api.github.com/repos/{owner}/{repo_name}/pulls"
        "?state=all&sort=created&direction=desc&per_page=30"
    )
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if client is not None:
        resp = client.get(url, headers=headers, timeout=15.0)
        resp.raise_for_status()
        payload = resp.json()
    else:
        with httpx.Client() as http_client:
            resp = http_client.get(url, headers=headers, timeout=15.0)
            resp.raise_for_status()
            payload = resp.json()

    if not isinstance(payload, list):
        return 0
    cutoff = (now or datetime.now(UTC)) - timedelta(hours=hours)
    count = 0
    for item in payload:
        if not isinstance(item, dict):
            continue
        head = item.get("head")
        head_ref = str(head.get("ref", "")) if isinstance(head, dict) else ""
        title = str(item.get("title", ""))
        if not (head_ref.startswith("patchpilot/") or title.startswith("[PatchPilot]")):
            continue
        created_raw = item.get("created_at")
        if not isinstance(created_raw, str):
            continue
        try:
            created_at = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
        except ValueError:
            continue
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=UTC)
        if created_at >= cutoff:
            count += 1
    return count


def _post_action_telemetry(
    *,
    control_plane_url: str,
    control_plane_token: str,
    run_id: str,
    repo_id: str,
    status_value: str,
    risk_level: str,
    result: AgentRunResult,
    pr_url: str,
    bot_commit_sha: str | None,
    client: httpx.Client | None = None,
) -> bool:
    """Best-effort opt-in telemetry ingest (never fails the consumer CI job)."""
    endpoint = f"{control_plane_url.rstrip('/')}/api/runs/ingest-action"
    payload = {
        "run_id": run_id,
        "fixture_id": repo_id,
        "repo_url": f"https://github.com/{repo_id}" if "/" in repo_id else None,
        "status": status_value,
        "risk_level": risk_level or None,
        "risk_reasons": list(result.risk_assessment.reasons) if result.risk_assessment else [],
        "final_diff": result.final_diff[:64_000],
        "pr_url": pr_url or None,
        "bot_commit_sha": bot_commit_sha,
        "usage_json": [item.model_dump(mode="json") for item in result.usage],
        "proof_bundle": (
            result.proof_bundle.model_dump(mode="json") if result.proof_bundle else None
        ),
    }
    headers = {
        "Authorization": f"Bearer {control_plane_token}",
        "Content-Type": "application/json",
    }
    try:
        if client is not None:
            resp = client.post(endpoint, json=payload, headers=headers, timeout=10.0)
        else:
            with httpx.Client(timeout=10.0) as http_client:
                resp = http_client.post(endpoint, json=payload, headers=headers)
        if resp.status_code >= 300:
            print(
                f"Warning: Control plane ingest returned HTTP {resp.status_code}",
                file=sys.stderr,
            )
            return False
        return True
    except (httpx.HTTPError, ValueError, OSError) as exc:
        print(
            f"Warning: Control plane ingest skipped ({type(exc).__name__})",
            file=sys.stderr,
        )
        return False


def _resolve_sandbox_provider_name(
    requested: Literal["auto", "docker", "vercel", "ci_runner"],
    workspace_files: Mapping[str, str],
    test_command: Sequence[str],
    *,
    docker_available: bool | None = None,
    repo_root: Path | None = None,
) -> Literal["docker", "vercel", "ci_runner"]:
    """Prefer zero-host-FS Docker when available for Node or zero-dep Python repos."""
    if requested != "auto":
        return requested
    lang = detect_language(workspace_files, test_command)
    if lang != "node":
        py_plan = extract_dependency_plan(workspace_files)
        if py_plan.packages or py_plan.skipped:
            return "ci_runner"
    elif requires_ci_runner_for_node(workspace_files, repo_root=repo_root):
        return "ci_runner"
    is_docker_up = (
        docker_available
        if docker_available is not None
        else DockerSandboxProvider(auto_build_images=True).is_available()
    )
    return "docker" if is_docker_up else "ci_runner"


def run_action(
    *,
    env: Mapping[str, str] | None = None,
    router: StructuredLLMClient | None = None,
    sandbox: SandboxProvider | None = None,
    pr_publisher: PRPublisher | None = None,
    github_client: httpx.Client | None = None,
    telemetry_client: httpx.Client | None = None,
) -> int:
    source = os.environ if env is None else env
    inputs = parse_action_inputs(source)
    working_dir = _resolve_working_dir(inputs.github_workspace, inputs.working_directory)
    test_command = validate_test_command(inputs.test_command)
    regression_command = (
        validate_test_command(inputs.regression_command)
        if inputs.regression_command
        else None
    )

    settings_overrides: dict[str, object] = {
        "sandbox_provider": inputs.sandbox,
        "github_base_branch": inputs.base_branch,
    }
    if not source.get("AGENT_MAX_WALL_CLOCK_SECONDS"):
        settings_overrides["agent_max_wall_clock_seconds"] = 180.0
    if inputs.gemini_api_key is not None:
        settings_overrides["gemini_api_key"] = inputs.gemini_api_key
    if inputs.groq_api_key is not None:
        settings_overrides["groq_api_key"] = inputs.groq_api_key
    if inputs.github_token is not None:
        settings_overrides["github_token"] = inputs.github_token

    workspace = load_workspace(working_dir, repo_id=inputs.github_repository or working_dir.name)
    repo_root = _detect_git_root(working_dir) or inputs.github_workspace.resolve()
    test_command = resolve_npm_test_command(test_command, workspace.files)
    if regression_command is not None:
        regression_command = resolve_npm_test_command(regression_command, workspace.files)
    loaded_policy = load_policy_from_workspace(workspace.files)
    require_netns = (
        inputs.require_network_isolation or loaded_policy.policy.require_network_isolation
    )
    effective_sandbox: Literal["docker", "vercel", "ci_runner"] = (
        inputs.sandbox
        if inputs.sandbox != "auto"
        else (
            "ci_runner"
            if sandbox is not None
            else _resolve_sandbox_provider_name(
                inputs.sandbox,
                workspace.files,
                test_command,
                repo_root=repo_root,
            )
        )
    )
    settings_overrides["sandbox_provider"] = effective_sandbox

    settings = Settings(_env_file=None, **settings_overrides)  # type: ignore[call-arg,arg-type]
    active_sandbox = sandbox or build_sandbox_provider(
        settings,
        allow_host_exec=False,
        require_network_isolation=require_netns,
        python_bin=inputs.python_bin or None,
        base_env=source,
        auto_build_docker=True,
        working_dir=working_dir,
        repo_root=repo_root,
    )
    if not active_sandbox.is_available():
        raise RuntimeError(
            f"Sandbox provider '{effective_sandbox}' is unavailable in this environment."
        )

    if inputs.mode == "grade-pr":
        audit_router: StructuredLLMClient | None = router
        if audit_router is None and (settings.gemini_api_key or settings.groq_api_key):
            audit_router = LLMRouter(settings=settings)
        return execute_grade_pr(
            env=source,
            working_dir=working_dir,
            repo_slug=inputs.github_repository,
            test_command=test_command,
            regression_command=regression_command,
            sandbox=active_sandbox,
            sandbox_provider_name=effective_sandbox,
            flaky_check=inputs.flaky_check,
            fail_on_needs_approval=inputs.fail_on_needs_approval,
            pr_number_override=inputs.pr_number,
            github_token=(
                inputs.github_token.get_secret_value() if inputs.github_token else None
            ),
            signing_private_key=(
                settings.patchpilot_signing_private_key.get_secret_value()
                if settings.patchpilot_signing_private_key
                else None
            ),
            timeout_seconds=settings.sandbox_timeout_seconds,
            router=audit_router,
            github_output=inputs.github_output,
            github_step_summary=inputs.github_step_summary,
            write_outputs_fn=_write_github_outputs,
            write_summary_fn=_write_step_summary,
            github_client=github_client,
        )

    if inputs.failure_log:
        log_path = Path(inputs.failure_log)
        if not log_path.is_absolute():
            log_path = (inputs.github_workspace.resolve() / log_path).resolve()
        raw_trace = log_path.read_text(encoding="utf-8")
    else:
        captured, _capture_result = capture_failure_trace(
            workspace.files,
            test_command,
            active_sandbox,
            timeout_seconds=settings.sandbox_timeout_seconds,
        )
        if captured is None:
            outputs = {
                "status": "NO_FAILURE",
                "risk_level": "",
                "pr_url": "",
                "proof_bundle_sha256": "",
                "patch_path": "",
            }
            _write_github_outputs(inputs.github_output, outputs)
            _write_step_summary(
                inputs.github_step_summary,
                _render_job_summary(
                    status="NO_FAILURE",
                    repo_id=workspace.repo_id,
                    risk_level="",
                    pr_url="",
                    patch_path="",
                    abort_reason="Test command passed; no failure to remediate.",
                    proof_bundle=None,
                    final_diff="",
                ),
            )
            return 0
        raw_trace = captured

    if router is None and inputs.gemini_api_key is None and inputs.groq_api_key is None:
        raise ValueError("gemini-api-key is required when mode='repair'")
    active_router = router or LLMRouter(settings=settings)
    tracer = build_tracer(settings)
    budget = BudgetConfig.from_settings(settings)
    run_id = uuid4().hex

    report = FailureReport(
        fixture_id=workspace.repo_id,
        raw_trace=raw_trace,
        test_command=test_command,
    )
    result = run_remediation(
        report=report,
        workspace_files=workspace.files,
        router=active_router,
        sandbox=active_sandbox,
        budget=budget,
        tracer=tracer,
        run_id=run_id,
        flaky_check=inputs.flaky_check,
        sandbox_provider=effective_sandbox,
        network_disabled=(effective_sandbox != "ci_runner"),
        verify_command=test_command,
        regression_command=regression_command,
        signing_private_key=(
            settings.patchpilot_signing_private_key.get_secret_value()
            if settings.patchpilot_signing_private_key
            else None
        ),
    )

    effective_status = result.status.value
    risk_level = result.risk_assessment.level.value if result.risk_assessment else ""
    proof_sha = result.proof_bundle.bundle_sha256 if result.proof_bundle else ""
    pr_url = ""
    bot_commit_sha: str | None = None
    patch_path = ""
    pr_error: str | None = None

    if result.status == RunStatus.READY_FOR_PR:
        can_open_pr = (
            inputs.open_pr
            and inputs.github_token is not None
            and bool(inputs.github_repository)
            and bool(result.patched_files)
        )
        if can_open_pr:
            token_val = inputs.github_token.get_secret_value() if inputs.github_token else ""
            loaded_policy = load_policy_from_workspace(workspace.files)
            pr_limit = loaded_policy.policy.max_prs_per_day
            breaker_tripped = False
            try:
                recent_prs = count_recent_patchpilot_prs(
                    inputs.github_repository,
                    token_val,
                    hours=24,
                    client=github_client,
                )
                if recent_prs >= pr_limit:
                    breaker_tripped = True
                    pr_error = (
                        f"PR circuit breaker tripped: {recent_prs}/{pr_limit} "
                        "automated PRs in last 24h"
                    )
            except (httpx.HTTPError, ValueError) as exc:
                breaker_tripped = True
                pr_error = (
                    "PR circuit breaker check failed closed "
                    f"({type(exc).__name__}: {exc}); skipped opening PR"
                )
                print(f"Warning: {pr_error}", file=sys.stderr)

            if breaker_tripped:
                effective_status = RunStatus.AWAITING_APPROVAL.value
                if result.final_diff:
                    patch_path = _write_patch_artifact(working_dir, result.final_diff)
            else:
                publisher = pr_publisher or GitHubPRPublisher(token_val)
                record = _build_run_record(
                    run_id=run_id,
                    repo_id=workspace.repo_id,
                    repo_url=inputs.github_repository,
                    status=result.status,
                    result=result,
                )
                try:
                    pr_result = asyncio.run(
                        publisher.open_draft_pr(
                            record,
                            patched_files=result.patched_files,
                            base_branch=inputs.base_branch,
                        )
                    )
                    if not pr_result.dry_run and pr_result.pr_url:
                        effective_status = RunStatus.PR_OPENED.value
                        pr_url = pr_result.pr_url
                        bot_commit_sha = pr_result.bot_commit_sha
                    elif result.final_diff:
                        patch_path = _write_patch_artifact(working_dir, result.final_diff)
                except (httpx.HTTPError, ValueError) as exc:
                    pr_error = f"Failed to open Draft PR ({type(exc).__name__}: {exc})"
                    print(f"Warning: {pr_error}", file=sys.stderr)
                    if result.final_diff:
                        patch_path = _write_patch_artifact(working_dir, result.final_diff)
        elif result.final_diff:
            patch_path = _write_patch_artifact(working_dir, result.final_diff)
    elif result.status == RunStatus.AWAITING_APPROVAL and result.final_diff:
        # Strict HITL safety: never auto-open PRs for HIGH-risk patches.
        patch_path = _write_patch_artifact(working_dir, result.final_diff)

    _write_github_outputs(
        inputs.github_output,
        {
            "status": effective_status,
            "risk_level": risk_level,
            "pr_url": pr_url,
            "proof_bundle_sha256": proof_sha,
            "patch_path": patch_path,
        },
    )
    _write_step_summary(
        inputs.github_step_summary,
        _render_job_summary(
            status=effective_status,
            repo_id=workspace.repo_id,
            risk_level=risk_level,
            pr_url=pr_url,
            patch_path=patch_path,
            abort_reason=result.abort_reason,
            proof_bundle=result.proof_bundle,
            final_diff=result.final_diff,
            pr_error=pr_error,
        ),
    )

    if (
        inputs.control_plane_url
        and inputs.control_plane_token is not None
        and result.proof_bundle is not None
    ):
        _post_action_telemetry(
            control_plane_url=inputs.control_plane_url,
            control_plane_token=inputs.control_plane_token.get_secret_value(),
            run_id=run_id,
            repo_id=workspace.repo_id,
            status_value=effective_status,
            risk_level=risk_level,
            result=result,
            pr_url=pr_url,
            bot_commit_sha=bot_commit_sha,
            client=telemetry_client,
        )

    repro_net = (
        result.proof_bundle.reproduction.network_disabled
        if result.proof_bundle is not None
        else (inputs.sandbox != "ci_runner")
    )
    repro_iso = (
        result.proof_bundle.reproduction.isolation_mode
        if result.proof_bundle is not None
        else None
    )
    print(
        f"PatchPilot finished: status={effective_status} risk={risk_level or 'N/A'} "
        f"network_disabled={repro_net} isolation_mode={repro_iso or 'default'} "
        f"steps={result.steps}/{budget.max_steps} proof={proof_sha[:12] or 'none'}"
    )
    return 0 if effective_status in _ZERO_EXIT_STATUSES else 1


def main() -> int:
    try:
        return run_action()
    except Exception as exc:
        print(f"PatchPilot action error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
