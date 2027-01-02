from __future__ import annotations

import io
import json
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from agent.dedup import normalize_repo_key
from agent.grader import GradeResult, grade_external_patch
from agent.router import StructuredLLMClient
from agent.workspace import load_workspace
from integrations.proof_bundle import render_proof_card_markdown
from sandbox.base import SandboxProvider

GRADE_CARD_MARKER = "<!-- patchpilot-grade-card -->"
_DEFAULT_PROOF_REL_PATH = ".patchpilot/proof-bundle.json"
_MAX_ARCHIVE_BYTES = 30 * 1024 * 1024


@dataclass(frozen=True)
class PRGradeContext:
    pr_number: int | None
    base_sha: str
    head_sha: str
    diff: str
    base_workspace_files: dict[str, str]


def _github_headers(token: str, *, accept: str = "application/vnd.github+json") -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "PatchPilot/2.0",
    }


def _split_repo_slug(repo_slug: str) -> tuple[str, str]:
    normalized = normalize_repo_key(repo_slug)
    if "/" not in normalized:
        raise ValueError(f"Invalid GitHub repository slug: {repo_slug!r}")
    owner, repo_name = normalized.split("/", 1)
    return owner, repo_name


def _run_git(
    args: Sequence[str], *, cwd: Path, check: bool = True
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        check=check,
        timeout=30,
    )


def _git_commit_exists(sha: str, *, cwd: Path) -> bool:
    if not sha:
        return False
    res = _run_git(["cat-file", "-e", f"{sha}^{{commit}}"], cwd=cwd, check=False)
    return res.returncode == 0


def _try_fetch_commit(sha: str, *, cwd: Path) -> bool:
    if _git_commit_exists(sha, cwd=cwd):
        return True
    if not sha or any(ch not in "0123456789abcdefABCDEF" for ch in sha):
        return False
    res = _run_git(["fetch", "--no-tags", "--depth=1", "origin", sha], cwd=cwd, check=False)
    return res.returncode == 0 and _git_commit_exists(sha, cwd=cwd)


def _safe_extract_tar_bytes(raw_tar: bytes, dest: Path) -> None:
    if len(raw_tar) > _MAX_ARCHIVE_BYTES:
        raise ValueError(f"Base git archive exceeds {_MAX_ARCHIVE_BYTES} byte limit")
    root = dest.resolve()
    total_written = 0
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as archive:
        for member in archive.getmembers():
            if not (member.isreg() or member.isdir()):
                continue
            member_path = Path(member.name)
            if member_path.is_absolute() or ".." in member_path.parts:
                raise ValueError(f"Unsafe path in git archive: {member.name!r}")
            target = (root / member_path).resolve()
            if target != root and not target.is_relative_to(root):
                raise ValueError(f"Escaping path in git archive: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            total_written += member.size
            if total_written > _MAX_ARCHIVE_BYTES:
                raise ValueError("Extracted base workspace exceeds size limit")
            target.parent.mkdir(parents=True, exist_ok=True)
            extracted = archive.extractfile(member)
            if extracted is None:
                continue
            with extracted, target.open("wb") as handle:
                handle.write(extracted.read())


def _load_base_workspace_from_git(base_sha: str, working_dir: Path, repo_id: str) -> dict[str, str]:
    archive_res = _run_git(["archive", "--format=tar", base_sha], cwd=working_dir, check=True)
    with tempfile.TemporaryDirectory(prefix="patchpilot-base-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        _safe_extract_tar_bytes(archive_res.stdout, tmp_path)
        return load_workspace(tmp_path, repo_id=repo_id).files


def _fetch_pr_metadata(
    repo_slug: str,
    pr_number: int,
    token: str,
    *,
    client: httpx.Client | None = None,
) -> tuple[str, str]:
    owner, repo_name = _split_repo_slug(repo_slug)
    url = f"https://api.github.com/repos/{owner}/{repo_name}/pulls/{pr_number}"
    headers = _github_headers(token)
    if client is not None:
        resp = client.get(url, headers=headers, timeout=15.0)
        resp.raise_for_status()
        payload = resp.json()
    else:
        with httpx.Client() as http_client:
            resp = http_client.get(url, headers=headers, timeout=15.0)
            resp.raise_for_status()
            payload = resp.json()
    base = payload.get("base") if isinstance(payload, dict) else None
    head = payload.get("head") if isinstance(payload, dict) else None
    base_sha = str(base.get("sha", "")).strip() if isinstance(base, dict) else ""
    head_sha = str(head.get("sha", "")).strip() if isinstance(head, dict) else ""
    if not base_sha or not head_sha:
        raise ValueError(f"PR #{pr_number} metadata missing base/head SHA")
    return base_sha, head_sha


def _fetch_pr_diff_api(
    repo_slug: str,
    pr_number: int,
    token: str,
    *,
    client: httpx.Client | None = None,
) -> str:
    owner, repo_name = _split_repo_slug(repo_slug)
    url = f"https://api.github.com/repos/{owner}/{repo_name}/pulls/{pr_number}"
    headers = _github_headers(token, accept="application/vnd.github.diff")
    if client is not None:
        resp = client.get(url, headers=headers, timeout=15.0)
        resp.raise_for_status()
        return resp.text
    with httpx.Client() as http_client:
        resp = http_client.get(url, headers=headers, timeout=15.0)
        resp.raise_for_status()
        return resp.text


def extract_pr_context(
    *,
    env: Mapping[str, str],
    working_dir: Path,
    repo_slug: str,
    github_token: str | None,
    pr_number_override: str = "",
    github_client: httpx.Client | None = None,
) -> PRGradeContext:
    pr_number: int | None = None
    base_sha = ""
    head_sha = ""

    override = pr_number_override.strip()
    if override:
        if not override.isdigit() or int(override) < 1:
            raise ValueError(f"Invalid pr-number input: {pr_number_override!r}")
        pr_number = int(override)

    event_path_raw = (env.get("GITHUB_EVENT_PATH") or "").strip()
    if event_path_raw and Path(event_path_raw).is_file():
        event_data = json.loads(Path(event_path_raw).read_text(encoding="utf-8"))
        pr_obj = event_data.get("pull_request") if isinstance(event_data, dict) else None
        if isinstance(pr_obj, dict):
            if pr_number is None and isinstance(pr_obj.get("number"), int):
                pr_number = pr_obj["number"]
            base_obj = pr_obj.get("base")
            head_obj = pr_obj.get("head")
            if isinstance(base_obj, dict):
                base_sha = str(base_obj.get("sha") or "").strip()
            if isinstance(head_obj, dict):
                head_sha = str(head_obj.get("sha") or "").strip()

    if pr_number is not None and (not base_sha or not head_sha) and github_token and repo_slug:
        base_sha, head_sha = _fetch_pr_metadata(
            repo_slug, pr_number, github_token, client=github_client
        )

    has_base = _try_fetch_commit(base_sha, cwd=working_dir) if base_sha else False
    has_head = _try_fetch_commit(head_sha, cwd=working_dir) if head_sha else False

    diff_text = ""
    if has_base and has_head:
        diff_res = _run_git(
            ["diff", "--no-ext-diff", f"{base_sha}...{head_sha}"],
            cwd=working_dir,
            check=True,
        )
        diff_text = diff_res.stdout.decode("utf-8", errors="replace")
    elif pr_number is not None and github_token and repo_slug:
        diff_text = _fetch_pr_diff_api(
            repo_slug, pr_number, github_token, client=github_client
        )
    else:
        raise ValueError(
            "Unable to resolve PR diff: supply a pull_request event payload or "
            "pr-number + github-token."
        )

    repo_id = repo_slug or working_dir.name
    if has_base:
        base_files = _load_base_workspace_from_git(base_sha, working_dir, repo_id)
    else:
        base_files = load_workspace(working_dir, repo_id=repo_id).files

    return PRGradeContext(
        pr_number=pr_number,
        base_sha=base_sha,
        head_sha=head_sha,
        diff=diff_text,
        base_workspace_files=base_files,
    )


def _verdict_badge(verdict: str) -> str:
    if verdict == "CHECKS_PASSED":
        return "✅ `CHECKS_PASSED`"
    if verdict == "NEEDS_APPROVAL":
        return "⚠️ `NEEDS_APPROVAL`"
    return "❌ `REJECTED`"


def render_grade_card_markdown(
    result: GradeResult,
    *,
    repo_id: str,
    pr_number: int | None,
    base_sha: str,
    head_sha: str,
) -> str:
    pr_label = f"PR #{pr_number}" if pr_number is not None else "PR"
    commit_span = (
        f"`{base_sha[:7]}...{head_sha[:7]}`" if (base_sha and head_sha) else "`working-tree`"
    )
    if result.unverified_report and result.targeted_passed:
        targeted_label = "UNVERIFIED (exit=0, no structured report)"
    else:
        targeted_label = "PASS" if result.targeted_passed else "FAIL"
    reg_label = (
        "N/A"
        if result.regression_passed is None
        else ("PASS" if result.regression_passed else "FAIL")
    )
    bundle = result.proof_bundle
    if bundle is not None:
        net_label = "network=off" if bundle.reproduction.network_disabled else "network=on"
        iso_label = bundle.reproduction.isolation_mode or "default"
        iso_parts = [iso_label, net_label]
        if bundle.reproduction.fs_isolated is True:
            iso_parts.append("fs=isolated")
        elif bundle.reproduction.fs_isolated is False:
            iso_parts.append("fs=shared")
        isolation_cell = (
            f"`{bundle.reproduction.sandbox_provider}` ({', '.join(iso_parts)})"
        )
    else:
        isolation_cell = "Rejected prior to sandbox execution"

    lines = [
        GRADE_CARD_MARKER,
        f"## PatchPilot Verification Card — {_verdict_badge(result.verdict)}",
        "",
        f"- **Target:** `{repo_id}` ({pr_label}, {commit_span})",
        f"- **Status:** `{result.status}`",
        f"- **Isolation:** {isolation_cell}",
        f"- **Tests:** targeted=`{targeted_label}`, regression=`{reg_label}`",
    ]
    if result.files_touched:
        lines.append(f"- **Files Touched:** `{'`, `'.join(result.files_touched)}`")
    if result.reasons:
        lines.extend(["", "### Reasons / Findings"])
        for reason in result.reasons:
            lines.append(f"- {reason}")
    if bundle is not None:
        lines.extend(["", render_proof_card_markdown(bundle)])
        if bundle.signature is not None:
            lines.extend(
                [
                    "",
                    "Verify locally:",
                    "```bash",
                    "patchpilot verify-proof proof-bundle.json "
                    f"--public-key {bundle.signature.public_key}",
                    "```",
                ]
            )
    return "\n".join(lines)


def upsert_sticky_pr_comment(
    *,
    repo_slug: str,
    pr_number: int,
    token: str,
    body: str,
    client: httpx.Client | None = None,
) -> str:
    owner, repo_name = _split_repo_slug(repo_slug)
    list_url = f"https://api.github.com/repos/{owner}/{repo_name}/issues/{pr_number}/comments"
    headers = _github_headers(token)

    def _do(http_client: httpx.Client) -> str:
        list_resp = http_client.get(
            list_url, headers=headers, params={"per_page": 100}, timeout=15.0
        )
        list_resp.raise_for_status()
        comments = list_resp.json()
        existing_id: int | None = None
        if isinstance(comments, list):
            for item in comments:
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("body"), str)
                    and GRADE_CARD_MARKER in item["body"]
                    and isinstance(item.get("id"), int)
                ):
                    existing_id = item["id"]
                    break
        if existing_id is not None:
            patch_url = (
                f"https://api.github.com/repos/{owner}/{repo_name}"
                f"/issues/comments/{existing_id}"
            )
            resp = http_client.patch(patch_url, headers=headers, json={"body": body}, timeout=15.0)
        else:
            resp = http_client.post(list_url, headers=headers, json={"body": body}, timeout=15.0)
        resp.raise_for_status()
        data = resp.json()
        return str(data.get("html_url", "")) if isinstance(data, dict) else ""

    if client is not None:
        return _do(client)
    with httpx.Client() as http_client:
        return _do(http_client)


def write_proof_artifact(working_dir: Path, result: GradeResult) -> str:
    if result.proof_bundle is None:
        return ""
    target = (working_dir / _DEFAULT_PROOF_REL_PATH).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(result.proof_bundle.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return str(target)


def execute_grade_pr(
    *,
    env: Mapping[str, str],
    working_dir: Path,
    repo_slug: str,
    test_command: list[str],
    regression_command: list[str] | None,
    sandbox: SandboxProvider,
    sandbox_provider_name: str,
    flaky_check: bool,
    fail_on_needs_approval: bool,
    pr_number_override: str,
    github_token: str | None,
    signing_private_key: str | None,
    timeout_seconds: int,
    router: StructuredLLMClient | None,
    github_output: Path | None,
    github_step_summary: Path | None,
    write_outputs_fn: Any,
    write_summary_fn: Any,
    github_client: httpx.Client | None = None,
) -> int:
    pr_ctx = extract_pr_context(
        env=env,
        working_dir=working_dir,
        repo_slug=repo_slug,
        github_token=github_token,
        pr_number_override=pr_number_override,
        github_client=github_client,
    )
    if not pr_ctx.diff.strip():
        result = GradeResult(
            verdict="REJECTED",
            status="PATCH_APPLY_FAILED",
            reasons=["PR diff is empty; nothing to grade"],
            targeted_passed=False,
            regression_passed=None,
        )
    else:
        result = grade_external_patch(
            workspace_files=pr_ctx.base_workspace_files,
            patch_diff=pr_ctx.diff,
            test_command=test_command,
            regression_command=regression_command,
            sandbox=sandbox,
            sandbox_provider_name=sandbox_provider_name,
            router=router,
            flaky_check=flaky_check,
            allow_passing_baseline=True,
            signing_private_key=signing_private_key,
            timeout_seconds=timeout_seconds,
            network_disabled=(sandbox_provider_name != "ci_runner"),
        )

    proof_path = write_proof_artifact(working_dir, result)
    card_md = render_grade_card_markdown(
        result,
        repo_id=repo_slug or working_dir.name,
        pr_number=pr_ctx.pr_number,
        base_sha=pr_ctx.base_sha,
        head_sha=pr_ctx.head_sha,
    )
    comment_url = ""
    if github_token and repo_slug and pr_ctx.pr_number is not None:
        try:
            comment_url = upsert_sticky_pr_comment(
                repo_slug=repo_slug,
                pr_number=pr_ctx.pr_number,
                token=github_token,
                body=card_md,
                client=github_client,
            )
        except (httpx.HTTPError, ValueError) as exc:
            print(
                f"Warning: Failed to upsert sticky PR comment ({type(exc).__name__}: {exc})",
                file=sys.stderr,
            )

    bundle = result.proof_bundle
    proof_sha = bundle.bundle_sha256 if bundle is not None else ""
    risk_level = result.risk_assessment.level.value if result.risk_assessment else ""
    write_outputs_fn(
        github_output,
        {
            "status": result.status,
            "verdict": result.verdict,
            "risk_level": risk_level,
            "pr_url": comment_url,
            "proof_bundle_sha256": proof_sha,
            "patch_path": proof_path,
        },
    )
    write_summary_fn(github_step_summary, card_md)

    repro_net = (
        bundle.reproduction.network_disabled
        if bundle is not None
        else (sandbox_provider_name != "ci_runner")
    )
    repro_iso = bundle.reproduction.isolation_mode if bundle is not None else None
    print(
        f"PatchPilot grade-pr finished: verdict={result.verdict} status={result.status} "
        f"risk={risk_level or 'N/A'} network_disabled={repro_net} "
        f"isolation_mode={repro_iso or 'default'} proof={proof_sha[:12] or 'none'}"
    )
    if result.verdict == "CHECKS_PASSED":
        return 0
    if result.verdict == "NEEDS_APPROVAL":
        reason_text = "; ".join(result.reasons) or "High-risk change requires human approval"
        print(f"::warning title=PatchPilot Needs Approval::{reason_text}")
        return 1 if fail_on_needs_approval else 0
    return 1
