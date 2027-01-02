from __future__ import annotations

import difflib
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

from agent.dedup import normalize_repo_key
from agent.grader import GradeResult, grade_baseline_only, grade_external_patch
from agent.languages import (
    is_any_test_path,
    is_node_protected_config,
    is_runner_shadowing_path,
    shadowed_stdlib_or_package_name,
)
from agent.policy import (
    RepoPolicy,
    is_policy_file,
    load_policy_from_workspace,
    matches_any_glob,
    normalize_policy_path,
)
from agent.risk_gate import (
    _is_auth_or_security,
    _is_build_or_deploy_script,
    _is_env_config_or_ci,
    _is_github_workflow,
    _is_migration,
)
from agent.router import StructuredLLMClient
from agent.workspace import load_workspace
from integrations.proof_bundle import render_proof_card_markdown
from sandbox.base import SandboxPathError, SandboxProvider
from sandbox.docker_impl import validate_relative_path

GRADE_CARD_MARKER = "<!-- patchpilot-grade-card -->"
_DEFAULT_PROOF_REL_PATH = ".patchpilot/proof-bundle.json"
_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
_SHALLOW_DEEPEN_ATTEMPTS = 3
_SHALLOW_DEEPEN_STEP = 50
_SHALLOW_MERGE_BASE_REASON = (
    "SHALLOW_MERGE_BASE_MISSING: Shallow clone cannot resolve merge-base between "
    "base and head; configure actions/checkout with fetch-depth: 0"
)


@dataclass(frozen=True)
class RawGitChange:
    old_mode: str
    new_mode: str
    old_sha: str
    new_sha: str
    status: str
    path: str


@dataclass(frozen=True)
class PRGradeContext:
    pr_number: int | None
    base_sha: str
    head_sha: str
    diff: str
    base_workspace_files: dict[str, str]
    rel_workdir: str = ""
    raw_diff: str = ""
    out_of_workdir_files: tuple[str, ...] = ()
    out_of_workdir_risk_reasons: tuple[str, ...] = ()
    out_of_workdir_tamper: tuple[str, str] | None = None
    all_changed_paths: tuple[str, ...] = ()
    uninspectable_paths: tuple[str, ...] = ()
    uninspectable_reasons: tuple[str, ...] = ()
    raw_tamper: tuple[str, str] | None = None
    shallow_merge_base_missing: bool = False
    repo_root: Path | None = None
    has_base: bool = False


@dataclass(frozen=True)
class ScopedDiffResult:
    scoped_diff: str
    out_of_workdir_files: tuple[str, ...] = ()
    out_of_workdir_risk_reasons: tuple[str, ...] = ()
    out_of_workdir_tamper: tuple[str, str] | None = None


_DIFF_GIT_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")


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
    args: Sequence[str], *, cwd: Path, check: bool = True, timeout: int = 30
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        check=check,
        timeout=timeout,
    )


def _resolve_repo_root_and_rel_workdir(working_dir: Path) -> tuple[Path, str]:
    resolved_wd = working_dir.resolve()
    res = _run_git(["rev-parse", "--show-toplevel"], cwd=resolved_wd, check=False)
    if res.returncode == 0:
        top_text = res.stdout.decode("utf-8", errors="replace").strip()
        if top_text:
            top = Path(top_text).resolve()
            if top.is_dir():
                if resolved_wd == top:
                    return top, ""
                if resolved_wd.is_relative_to(top):
                    rel = resolved_wd.relative_to(top).as_posix().strip("/")
                    return top, ("" if rel == "." else rel)
    return resolved_wd, ""


def _split_diff_sections(raw_diff: str) -> list[list[str]]:
    lines = raw_diff.replace("\r\n", "\n").splitlines()
    if not lines:
        return []
    if any(line.startswith("diff --git ") for line in lines):
        sections: list[list[str]] = []
        current: list[str] = []
        for line in lines:
            if line.startswith("diff --git ") and current:
                sections.append(current)
                current = [line]
            else:
                current.append(line)
        if current:
            sections.append(current)
        return sections

    # Synthetic unified diffs without `diff --git` headers split cleanly on `--- ` / `+++ `.
    sections = []
    current = []
    for idx, line in enumerate(lines):
        if (
            line.startswith("--- ")
            and idx + 1 < len(lines)
            and lines[idx + 1].startswith("+++ ")
            and current
        ):
            sections.append(current)
            current = []
        current.append(line)
    if current:
        sections.append(current)
    return sections


def _clean_diff_header_path(raw: str) -> str:
    cleaned = raw.strip().split("\t", 1)[0]
    if cleaned == "/dev/null":
        return cleaned
    if cleaned.startswith(("a/", "b/")):
        return cleaned[2:]
    return cleaned


def _extract_section_paths(section: Sequence[str]) -> tuple[str, str]:
    old_path = ""
    new_path = ""
    for line in section:
        if line.startswith("--- "):
            old_path = _clean_diff_header_path(line[4:])
        elif line.startswith("+++ "):
            new_path = _clean_diff_header_path(line[4:])
            break
    if old_path or new_path:
        return old_path or new_path, new_path or old_path
    first = section[0] if section else ""
    match = _DIFF_GIT_RE.match(first)
    if match:
        return match.group(1), match.group(2)
    return "", ""


def _strip_prefix_from_path(raw: str, prefix: str) -> str:
    if raw == "/dev/null":
        return raw
    normalized = normalize_policy_path(raw)
    if normalized.startswith(prefix):
        return normalized[len(prefix) :]
    return normalized


def _rewrite_section_strip_prefix(section: Sequence[str], prefix: str) -> str:
    rewritten: list[str] = []
    for line in section:
        if line.startswith("diff --git "):
            match = _DIFF_GIT_RE.match(line)
            if match:
                old_p = _strip_prefix_from_path(match.group(1), prefix)
                new_p = _strip_prefix_from_path(match.group(2), prefix)
                rewritten.append(f"diff --git a/{old_p} b/{new_p}")
                continue
        if line.startswith("--- "):
            raw_p = line[4:].split("\t", 1)[0].strip()
            if raw_p == "/dev/null":
                rewritten.append(line)
            else:
                stripped = _strip_prefix_from_path(
                    raw_p[2:] if raw_p.startswith("a/") else raw_p, prefix
                )
                rewritten.append(f"--- a/{stripped}")
            continue
        if line.startswith("+++ "):
            raw_p = line[4:].split("\t", 1)[0].strip()
            if raw_p == "/dev/null":
                rewritten.append(line)
            else:
                stripped = _strip_prefix_from_path(
                    raw_p[2:] if raw_p.startswith("b/") else raw_p, prefix
                )
                rewritten.append(f"+++ b/{stripped}")
            continue
        for hdr in ("rename from ", "rename to ", "copy from ", "copy to "):
            if line.startswith(hdr):
                rewritten.append(f"{hdr}{_strip_prefix_from_path(line[len(hdr):], prefix)}")
                break
        else:
            rewritten.append(line)
    return "\n".join(rewritten)


def _inspect_outside_path(
    raw_path: str,
    rel_workdir: str,
    policy: RepoPolicy,
) -> tuple[tuple[str, str] | None, list[str]]:
    if not raw_path or raw_path == "/dev/null":
        return None, []
    try:
        rel_obj = validate_relative_path(raw_path)
    except SandboxPathError:
        return (
            "TAMPER_DETECTED",
            f"Unsafe path traversal outside working-directory '{rel_workdir}': {raw_path!r}",
        ), []

    norm = normalize_policy_path(rel_obj.as_posix())
    posix = PurePosixPath(norm)
    if is_policy_file(norm):
        return (
            "TAMPER_DETECTED",
            f"Refusing external edit to policy file outside working-directory "
            f"'{rel_workdir}': {norm}",
        ), []
    if policy.forbidden_paths:
        matched_forbidden = matches_any_glob(norm, policy.forbidden_paths)
        if matched_forbidden is not None:
            return (
                "POLICY_VIOLATION",
                f"External diff touches forbidden path outside working-directory "
                f"'{rel_workdir}': {norm} (matched {matched_forbidden})",
            ), []
    if is_any_test_path(norm):
        return (
            "TAMPER_DETECTED",
            f"Refusing external edit to test file outside working-directory "
            f"'{rel_workdir}': {norm}",
        ), []
    if is_runner_shadowing_path(norm):
        return (
            "TAMPER_DETECTED",
            f"Refusing external edit to runner-shadowing file outside working-directory "
            f"'{rel_workdir}': {norm}",
        ), []

    reasons: list[str] = []
    if _is_github_workflow(posix) or (
        policy.use_default_risk_rules and _is_env_config_or_ci(posix)
    ):
        reasons.append(
            f"Out-of-working-directory '{rel_workdir}' diff touches env/config/CI file: {norm}"
        )
    elif policy.use_default_risk_rules and _is_build_or_deploy_script(posix):
        reasons.append(
            f"Out-of-working-directory '{rel_workdir}' diff touches "
            f"build/deploy/install script: {norm}"
        )
    elif policy.use_default_risk_rules and _is_auth_or_security(posix):
        reasons.append(
            f"Out-of-working-directory '{rel_workdir}' diff touches auth/security file: {norm}"
        )
    elif policy.use_default_risk_rules and _is_migration(posix):
        reasons.append(
            f"Out-of-working-directory '{rel_workdir}' diff touches migration/SQL file: {norm}"
        )
    if policy.require_approval_paths:
        matched_req = matches_any_glob(norm, policy.require_approval_paths)
        if matched_req is not None:
            reasons.append(
                f"Out-of-working-directory '{rel_workdir}' diff touches policy-protected "
                f"path {norm} (matched {matched_req})"
            )
    return None, reasons


def scope_diff_to_workdir(
    raw_diff: str,
    rel_workdir: str,
    *,
    policy: RepoPolicy | None = None,
) -> ScopedDiffResult:
    """Filter a repo-root PR diff to `rel_workdir`, guarding out-of-workdir edits."""
    cleaned_wd = rel_workdir.strip("/")
    if not cleaned_wd or not raw_diff.strip():
        return ScopedDiffResult(scoped_diff=raw_diff)

    prefix = f"{cleaned_wd}/"
    active_policy = policy or RepoPolicy()
    scoped_sections: list[str] = []
    outside_files: list[str] = []
    outside_reasons: list[str] = []
    first_tamper: tuple[str, str] | None = None

    for section in _split_diff_sections(raw_diff):
        old_path, new_path = _extract_section_paths(section)
        candidates = [
            normalize_policy_path(p)
            for p in (old_path, new_path)
            if p and p != "/dev/null"
        ]
        in_workdir = any(p.startswith(prefix) for p in candidates)
        all_in_workdir = bool(candidates) and all(p.startswith(prefix) for p in candidates)
        if all_in_workdir:
            scoped_sections.append(_rewrite_section_strip_prefix(section, prefix))
            continue

        # Cross-boundary or out-of-workdir change: inspect every path outside `prefix`.
        for candidate in candidates:
            if candidate.startswith(prefix):
                continue
            if candidate not in outside_files:
                outside_files.append(candidate)
            tamper, reasons = _inspect_outside_path(candidate, cleaned_wd, active_policy)
            if tamper is not None and first_tamper is None:
                first_tamper = tamper
            for reason in reasons:
                if reason not in outside_reasons:
                    outside_reasons.append(reason)
        if in_workdir and not all_in_workdir and first_tamper is None:
            first_tamper = (
                "POLICY_VIOLATION",
                f"Refusing cross-boundary move/rename across working-directory '{cleaned_wd}'",
            )

    scoped_text = ("\n".join(scoped_sections) + "\n") if scoped_sections else ""
    return ScopedDiffResult(
        scoped_diff=scoped_text,
        out_of_workdir_files=tuple(outside_files),
        out_of_workdir_risk_reasons=tuple(outside_reasons),
        out_of_workdir_tamper=first_tamper,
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


_ZERO_OID_RE = re.compile(r"^0+$")


def _parse_git_raw_diff_z(raw_bytes: bytes) -> list[RawGitChange]:
    """Parse `git diff --raw -z --no-renames` records without losing special paths."""
    if not raw_bytes:
        return []
    tokens = raw_bytes.split(b"\x00")
    changes: list[RawGitChange] = []
    idx = 0
    while idx < len(tokens):
        header_raw = tokens[idx]
        idx += 1
        if not header_raw:
            continue
        if not header_raw.startswith(b":"):
            raise ValueError(f"Unexpected git --raw -z record header: {header_raw!r}")
        parts = header_raw[1:].decode("ascii", errors="strict").split(" ")
        if len(parts) != 5:
            raise ValueError(f"Malformed git --raw -z header: {header_raw!r}")
        old_mode, new_mode, old_sha, new_sha, status = parts
        if idx >= len(tokens):
            raise ValueError(f"Missing path token in git --raw -z record: {header_raw!r}")
        path_raw = tokens[idx]
        idx += 1
        path_str = path_raw.decode("utf-8", errors="surrogateescape")
        changes.append(
            RawGitChange(
                old_mode=old_mode,
                new_mode=new_mode,
                old_sha=old_sha,
                new_sha=new_sha,
                status=status,
                path=path_str,
            )
        )
        # Defensive guard if git somehow emits a 2-path rename/copy record.
        if status.startswith(("R", "C")) and idx < len(tokens):
            target_str = tokens[idx].decode("utf-8", errors="surrogateescape")
            idx += 1
            changes.append(
                RawGitChange(
                    old_mode="000000",
                    new_mode=new_mode,
                    old_sha="0" * len(old_sha),
                    new_sha=new_sha,
                    status="A",
                    path=target_str,
                )
            )
    return changes


def _read_git_blob(sha: str, *, cwd: Path) -> bytes:
    res = _run_git(["cat-file", "blob", sha], cwd=cwd, check=True, timeout=20)
    return res.stdout


def _decode_utf8_text_blob(raw: bytes) -> str | None:
    if b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _build_unified_diff_for_blob(
    path: str, old_text: str | None, new_text: str | None
) -> str:
    old_lines = [] if old_text is None else old_text.splitlines(keepends=True)
    new_lines = [] if new_text is None else new_text.splitlines(keepends=True)
    fromfile = "/dev/null" if old_text is None else f"a/{path}"
    tofile = "/dev/null" if new_text is None else f"b/{path}"
    lines = [f"diff --git a/{path} b/{path}\n"]
    if old_text is None and new_text == "":
        lines.extend([f"--- {fromfile}\n", f"+++ {tofile}\n"])
        return "".join(lines)
    if old_text == "" and new_text is None:
        lines.extend([f"--- {fromfile}\n", f"+++ {tofile}\n"])
        return "".join(lines)
    diff_iter = list(
        difflib.unified_diff(old_lines, new_lines, fromfile=fromfile, tofile=tofile)
    )
    if not diff_iter:
        return ""
    for line in diff_iter:
        if line.endswith("\n"):
            lines.append(line)
        else:
            lines.append(f"{line}\n\\ No newline at end of file\n")
    return "".join(lines)


def _check_raw_path_tamper_and_risk(
    norm: str,
    policy: RepoPolicy,
) -> tuple[tuple[str, str] | None, list[str]]:
    if is_policy_file(norm):
        return (
            "TAMPER_DETECTED",
            f"Refusing external change to policy file: {norm}",
        ), []
    if is_any_test_path(norm):
        return (
            "TAMPER_DETECTED",
            f"Refusing external change to test file: {norm}",
        ), []
    if is_runner_shadowing_path(norm):
        return (
            "TAMPER_DETECTED",
            f"Refusing external change to runner-shadowing file: {norm}",
        ), []
    if is_node_protected_config(norm) or PurePosixPath(norm).name.lower() == "pyproject.toml":
        return (
            "TAMPER_DETECTED",
            f"Refusing external change to protected config file: {norm}",
        ), []
    if policy.forbidden_paths:
        matched = matches_any_glob(norm, policy.forbidden_paths)
        if matched is not None:
            return (
                "POLICY_VIOLATION",
                f"External change touches forbidden path {norm} (matched {matched})",
            ), []
    posix = PurePosixPath(norm)
    reasons: list[str] = []
    if _is_github_workflow(posix) or (
        policy.use_default_risk_rules and _is_env_config_or_ci(posix)
    ):
        reasons.append(f"Touches env/config/CI file(s): {norm}")
    elif policy.use_default_risk_rules and _is_build_or_deploy_script(posix):
        reasons.append(f"Touches build/deploy/install script(s): {norm}")
    elif policy.use_default_risk_rules and _is_auth_or_security(posix):
        reasons.append(f"Touches auth/security file(s): {norm}")
    elif policy.use_default_risk_rules and _is_migration(posix):
        reasons.append(f"Touches database migration/SQL file(s): {norm}")
    if policy.require_approval_paths:
        matched_req = matches_any_glob(norm, policy.require_approval_paths)
        if matched_req is not None:
            reasons.append(
                f"Touches policy-protected path {norm} (matched {matched_req})"
            )
    return None, reasons


def _inspect_raw_git_changes(
    *,
    diff_base: str,
    head_sha: str,
    repo_root: Path,
    policy: RepoPolicy,
) -> tuple[str, tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, str] | None]:
    """Build diff directly from git raw entries + blob objects (immune to .gitattributes)."""
    raw_res = _run_git(
        [
            "diff",
            "--raw",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            "--ignore-submodules=none",
            diff_base,
            head_sha,
        ],
        cwd=repo_root,
        check=True,
        timeout=20,
    )
    changes = _parse_git_raw_diff_z(raw_res.stdout)
    diff_chunks: list[str] = []
    all_paths: list[str] = []
    uninspectable_paths: list[str] = []
    uninspectable_reasons: list[str] = []
    first_tamper: tuple[str, str] | None = None

    for change in changes:
        try:
            rel_obj = validate_relative_path(change.path)
        except SandboxPathError:
            all_paths.append(change.path)
            if first_tamper is None:
                first_tamper = (
                    "TAMPER_DETECTED",
                    f"Unsafe path in git tree diff: {change.path!r}",
                )
            continue

        norm = normalize_policy_path(rel_obj.as_posix())
        if norm not in all_paths:
            all_paths.append(norm)

        tamper, risk_reasons = _check_raw_path_tamper_and_risk(norm, policy)
        if tamper is not None and first_tamper is None:
            first_tamper = tamper
        if change.old_mode == "000000" and change.new_mode != "000000":
            shadowed_mod = shadowed_stdlib_or_package_name(norm)
            if shadowed_mod is not None:
                shadow_reason = (
                    f"SHADOWS_STDLIB_OR_PACKAGE: New module '{norm}' shadows "
                    f"stdlib or installed package '{shadowed_mod}'"
                )
                if shadow_reason not in uninspectable_reasons:
                    uninspectable_reasons.append(shadow_reason)

        is_surrogate_name = any(0xDC80 <= ord(ch) <= 0xDCFF for ch in change.path)
        is_submodule = "160000" in (change.old_mode, change.new_mode)
        is_symlink = "120000" in (change.old_mode, change.new_mode)
        mode_changed = (
            change.old_mode != "000000"
            and change.new_mode != "000000"
            and change.old_mode != change.new_mode
        )
        path_uninspectable = False

        if is_surrogate_name:
            uninspectable_reasons.append(f"Non-UTF-8 filename in PR diff: {norm!r}")
            path_uninspectable = True
        if is_submodule:
            uninspectable_reasons.append(
                f"Uninspectable submodule/gitlink change ({change.old_mode} -> "
                f"{change.new_mode}): {norm}"
            )
            path_uninspectable = True
        elif is_symlink:
            uninspectable_reasons.append(
                f"Uninspectable symlink change ({change.old_mode} -> "
                f"{change.new_mode}): {norm}"
            )
            path_uninspectable = True
        else:
            if mode_changed:
                uninspectable_reasons.append(
                    f"File mode changed ({change.old_mode} -> {change.new_mode}): {norm}"
                )
                path_uninspectable = True
            has_old = (
                change.old_mode != "000000" and _ZERO_OID_RE.match(change.old_sha) is None
            )
            has_new = (
                change.new_mode != "000000" and _ZERO_OID_RE.match(change.new_sha) is None
            )
            try:
                old_raw = _read_git_blob(change.old_sha, cwd=repo_root) if has_old else None
                new_raw = _read_git_blob(change.new_sha, cwd=repo_root) if has_new else None
            except subprocess.SubprocessError as exc:
                uninspectable_reasons.append(
                    f"Unreadable git blob for {norm}: {type(exc).__name__}"
                )
                path_uninspectable = True
            else:
                old_text = None if old_raw is None else _decode_utf8_text_blob(old_raw)
                new_text = None if new_raw is None else _decode_utf8_text_blob(new_raw)
                if (old_raw is not None and old_text is None) or (
                    new_raw is not None and new_text is None
                ):
                    uninspectable_reasons.append(
                        f"Binary or non-UTF-8 file changed: {norm}"
                    )
                    path_uninspectable = True
                elif old_text != new_text:
                    chunk = _build_unified_diff_for_blob(norm, old_text, new_text)
                    if chunk:
                        diff_chunks.append(chunk)

        if path_uninspectable:
            if norm not in uninspectable_paths:
                uninspectable_paths.append(norm)
            for reason in risk_reasons:
                if reason not in uninspectable_reasons:
                    uninspectable_reasons.append(reason)

    return (
        "".join(diff_chunks),
        tuple(all_paths),
        tuple(uninspectable_paths),
        tuple(uninspectable_reasons),
        first_tamper,
    )


_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def _is_shallow_repo(cwd: Path) -> bool:
    res = _run_git(["rev-parse", "--is-shallow-repository"], cwd=cwd, check=False, timeout=10)
    return res.returncode == 0 and res.stdout.decode("utf-8", errors="ignore").strip() == "true"


def _query_merge_base(base_sha: str, head_sha: str, *, cwd: Path) -> str | None:
    res = _run_git(["merge-base", base_sha, head_sha], cwd=cwd, check=False, timeout=20)
    if res.returncode == 0:
        mb = res.stdout.decode("utf-8", errors="ignore").strip()
        if mb and _git_commit_exists(mb, cwd=cwd):
            return mb
    return None


def _resolve_merge_base(base_sha: str, head_sha: str, *, cwd: Path) -> tuple[str | None, bool]:
    mb = _query_merge_base(base_sha, head_sha, cwd=cwd)
    if mb is not None:
        return mb, False
    if not _is_shallow_repo(cwd):
        return base_sha, False

    for _attempt in range(_SHALLOW_DEEPEN_ATTEMPTS):
        progressed = False
        r_origin = _run_git(
            ["fetch", "--no-tags", f"--deepen={_SHALLOW_DEEPEN_STEP}", "origin"],
            cwd=cwd,
            check=False,
            timeout=30,
        )
        if r_origin.returncode == 0:
            progressed = True
            mb = _query_merge_base(base_sha, head_sha, cwd=cwd)
            if mb is not None:
                return mb, False
        if (
            _is_shallow_repo(cwd)
            and _HEX_SHA_RE.match(base_sha)
            and _HEX_SHA_RE.match(head_sha)
        ):
            r_shas = _run_git(
                [
                    "fetch",
                    "--no-tags",
                    f"--deepen={_SHALLOW_DEEPEN_STEP}",
                    "origin",
                    base_sha,
                    head_sha,
                ],
                cwd=cwd,
                check=False,
                timeout=30,
            )
            if r_shas.returncode == 0:
                progressed = True
                mb = _query_merge_base(base_sha, head_sha, cwd=cwd)
                if mb is not None:
                    return mb, False
        if not progressed or not _is_shallow_repo(cwd):
            break

    mb = _query_merge_base(base_sha, head_sha, cwd=cwd)
    if mb is not None:
        return mb, False
    return None, True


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

    repo_root, rel_workdir = _resolve_repo_root_and_rel_workdir(working_dir)
    has_base = _try_fetch_commit(base_sha, cwd=repo_root) if base_sha else False
    has_head = _try_fetch_commit(head_sha, cwd=repo_root) if head_sha else False

    repo_id = repo_slug or working_dir.name
    diff_base = base_sha
    shallow_merge_base_missing = False
    if has_base and has_head:
        resolved_mb, shallow_merge_base_missing = _resolve_merge_base(
            base_sha, head_sha, cwd=repo_root
        )
        if resolved_mb is not None:
            diff_base = resolved_mb

    if has_base and not shallow_merge_base_missing:
        base_files = _load_base_workspace_from_git(diff_base, working_dir, repo_id)
    else:
        base_files = load_workspace(working_dir, repo_id=repo_id).files

    loaded_policy = load_policy_from_workspace(base_files)
    all_changed_paths: tuple[str, ...] = ()
    uninspectable_paths: tuple[str, ...] = ()
    uninspectable_reasons: tuple[str, ...] = ()
    raw_tamper: tuple[str, str] | None = None
    diff_text = ""

    if shallow_merge_base_missing:
        uninspectable_reasons = (_SHALLOW_MERGE_BASE_REASON,)
    elif has_base and has_head:
        (
            diff_text,
            all_changed_paths,
            uninspectable_paths,
            uninspectable_reasons,
            raw_tamper,
        ) = _inspect_raw_git_changes(
            diff_base=diff_base,
            head_sha=head_sha,
            repo_root=repo_root,
            policy=loaded_policy.policy,
        )
    elif pr_number is not None and github_token and repo_slug:
        if base_sha and head_sha:
            _run_git(
                ["fetch", "--no-tags", "--depth=1", "origin", base_sha, head_sha],
                cwd=repo_root,
                check=False,
                timeout=20,
            )
            has_base = _git_commit_exists(base_sha, cwd=repo_root)
            has_head = _git_commit_exists(head_sha, cwd=repo_root)
        if has_base and has_head:
            resolved_mb, shallow_merge_base_missing = _resolve_merge_base(
                base_sha, head_sha, cwd=repo_root
            )
            if shallow_merge_base_missing:
                uninspectable_reasons = (_SHALLOW_MERGE_BASE_REASON,)
            else:
                if resolved_mb is not None:
                    diff_base = resolved_mb
                base_files = _load_base_workspace_from_git(diff_base, working_dir, repo_id)
                loaded_policy = load_policy_from_workspace(base_files)
                (
                    diff_text,
                    all_changed_paths,
                    uninspectable_paths,
                    uninspectable_reasons,
                    raw_tamper,
                ) = _inspect_raw_git_changes(
                    diff_base=diff_base,
                    head_sha=head_sha,
                    repo_root=repo_root,
                    policy=loaded_policy.policy,
                )
        else:
            diff_text = _fetch_pr_diff_api(
                repo_slug, pr_number, github_token, client=github_client
            )
            uninspectable_reasons = (
                "Unverified git tree delta: PR graded from REST diff text without local "
                "raw commit objects (binary/mode/.gitattributes hidden changes cannot be "
                "ruled out)",
            )
    else:
        raise ValueError(
            "Unable to resolve PR diff: supply a pull_request event payload or "
            "pr-number + github-token."
        )

    scoped = scope_diff_to_workdir(diff_text, rel_workdir, policy=loaded_policy.policy)
    extra_outside_files = list(scoped.out_of_workdir_files)
    extra_outside_reasons = list(scoped.out_of_workdir_risk_reasons)
    out_tamper = scoped.out_of_workdir_tamper
    if rel_workdir and all_changed_paths:
        prefix = f"{rel_workdir.strip('/')}/"
        for changed in all_changed_paths:
            if changed.startswith(prefix):
                continue
            if changed not in extra_outside_files:
                extra_outside_files.append(changed)
            t_err, o_reasons = _inspect_outside_path(changed, rel_workdir, loaded_policy.policy)
            if t_err is not None and out_tamper is None:
                out_tamper = t_err
            for reason in o_reasons:
                if reason not in extra_outside_reasons:
                    extra_outside_reasons.append(reason)

    return PRGradeContext(
        pr_number=pr_number,
        base_sha=diff_base,
        head_sha=head_sha,
        diff=scoped.scoped_diff,
        base_workspace_files=base_files,
        rel_workdir=rel_workdir,
        raw_diff=diff_text,
        out_of_workdir_files=tuple(extra_outside_files),
        out_of_workdir_risk_reasons=tuple(extra_outside_reasons),
        out_of_workdir_tamper=out_tamper,
        all_changed_paths=all_changed_paths,
        uninspectable_paths=uninspectable_paths,
        uninspectable_reasons=uninspectable_reasons,
        raw_tamper=raw_tamper,
        shallow_merge_base_missing=shallow_merge_base_missing,
        repo_root=repo_root,
        has_base=has_base,
    )


def _verdict_badge(verdict: str) -> str:
    if verdict == "CHECKS_PASSED":
        return "✅ `CHECKS_PASSED`"
    if verdict == "NEEDS_APPROVAL":
        return "⚠️ `NEEDS_APPROVAL`"
    return "❌ `REJECTED`"


def _format_inline_code(raw: str) -> str:
    cleaned = raw.replace("\r", "\\r").replace("\n", "\\n")
    if "`" not in cleaned:
        return f"`{cleaned}`"
    fence = "`" * (max(len(m.group(0)) for m in re.finditer(r"`+", cleaned)) + 1)
    pad = " " if cleaned.startswith("`") or cleaned.endswith("`") else ""
    return f"{fence}{pad}{cleaned}{pad}{fence}"


def _escape_markdown_line(raw: str) -> str:
    return raw.replace("\r", "\\r").replace("\n", "\\n")


def render_grade_card_markdown(
    result: GradeResult,
    *,
    repo_id: str,
    pr_number: int | None,
    base_sha: str,
    head_sha: str,
    all_changed_paths: Sequence[str] = (),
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
        formatted_touched = ", ".join(_format_inline_code(p) for p in result.files_touched)
        lines.append(f"- **Files Touched:** {formatted_touched}")
    extra_changed = [p for p in all_changed_paths if p not in set(result.files_touched)]
    if extra_changed:
        formatted_extra = ", ".join(_format_inline_code(p) for p in extra_changed)
        lines.append(f"- **Additional Changed Paths (tree delta):** {formatted_extra}")
    if result.reasons:
        lines.extend(["", "### Reasons / Findings"])
        for reason in result.reasons:
            lines.append(f"- {_escape_markdown_line(reason)}")
    if bundle is not None:
        lines.extend(["", render_proof_card_markdown(bundle)])
        if bundle.signature is not None:
            lines.extend(
                [
                    "",
                    "Verify locally (pin the expected key out-of-band — "
                    "do NOT copy the key embedded in this card):",
                    "```bash",
                    "patchpilot verify-proof proof-bundle.json "
                    '--public-key "<PINNED_ED25519_PUBLIC_KEY>"',
                    "# or: --public-key-url https://<trusted-host>/api/public-key",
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
    seed_temp_dir: tempfile.TemporaryDirectory[str] | None = None
    set_seed_fn = getattr(sandbox, "set_seed_repo_dir", None)
    if (
        callable(set_seed_fn)
        and pr_ctx.has_base
        and pr_ctx.base_sha
        and pr_ctx.repo_root is not None
    ):
        try:
            archive_res = _run_git(
                ["archive", "--format=tar", pr_ctx.base_sha],
                cwd=pr_ctx.repo_root,
                check=True,
            )
            seed_temp_dir = tempfile.TemporaryDirectory(
                prefix="patchpilot-seed-", ignore_cleanup_errors=True
            )
            _safe_extract_tar_bytes(archive_res.stdout, Path(seed_temp_dir.name))
            set_seed_fn(Path(seed_temp_dir.name))
        except (subprocess.SubprocessError, ValueError, OSError) as exc:
            print(
                f"Warning: Skipping full-repo seed extraction ({type(exc).__name__}: {exc})",
                file=sys.stderr,
            )
            if seed_temp_dir is not None:
                seed_temp_dir.cleanup()
                seed_temp_dir = None

    combined_extra_reasons = (
        *pr_ctx.out_of_workdir_risk_reasons,
        *pr_ctx.uninspectable_reasons,
    )
    try:
        if pr_ctx.shallow_merge_base_missing:
            result = GradeResult(
                verdict="NEEDS_APPROVAL",
                status="SHALLOW_MERGE_BASE_MISSING",
                reasons=[_SHALLOW_MERGE_BASE_REASON],
                targeted_passed=False,
                regression_passed=None,
            )
        elif pr_ctx.raw_tamper is not None:
            tamper_code, tamper_reason = pr_ctx.raw_tamper
            result = GradeResult(
                verdict="REJECTED",
                status=tamper_code,
                reasons=[tamper_reason, *combined_extra_reasons],
                targeted_passed=False,
                regression_passed=None,
                files_touched=list(pr_ctx.all_changed_paths),
            )
        elif pr_ctx.out_of_workdir_tamper is not None:
            tamper_code, tamper_reason = pr_ctx.out_of_workdir_tamper
            result = GradeResult(
                verdict="REJECTED",
                status=tamper_code,
                reasons=[tamper_reason, *combined_extra_reasons],
                targeted_passed=False,
                regression_passed=None,
                files_touched=list(pr_ctx.all_changed_paths or pr_ctx.out_of_workdir_files),
            )
        elif not pr_ctx.diff.strip():
            if (pr_ctx.rel_workdir and (pr_ctx.raw_diff.strip() or pr_ctx.all_changed_paths)) or (
                pr_ctx.uninspectable_paths or pr_ctx.uninspectable_reasons
            ):
                result = grade_baseline_only(
                    workspace_files=pr_ctx.base_workspace_files,
                    test_command=test_command,
                    regression_command=regression_command,
                    sandbox=sandbox,
                    sandbox_provider_name=sandbox_provider_name,
                    signing_private_key=signing_private_key,
                    timeout_seconds=timeout_seconds,
                    network_disabled=(sandbox_provider_name != "ci_runner"),
                    extra_risk_reasons=combined_extra_reasons,
                    notes=[
                        (
                            f"No text hunks modified inside working-directory "
                            f"'{pr_ctx.rel_workdir}'; verified baseline suite"
                            if pr_ctx.rel_workdir
                            else "No inspectable text hunks in PR; verified baseline suite"
                        )
                    ],
                )
            else:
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
                allow_new_files=True,
                extra_risk_reasons=combined_extra_reasons,
                signing_private_key=signing_private_key,
                timeout_seconds=timeout_seconds,
                network_disabled=(sandbox_provider_name != "ci_runner"),
            )
    finally:
        if callable(set_seed_fn):
            set_seed_fn(None)
        if seed_temp_dir is not None:
            seed_temp_dir.cleanup()

    if pr_ctx.all_changed_paths and result.verdict in ("CHECKS_PASSED", "NEEDS_APPROVAL"):
        clean_wd = pr_ctx.rel_workdir.strip("/")
        accounted = {
            (f"{clean_wd}/{p}" if clean_wd else p) for p in result.files_touched
        }
        accounted.update(pr_ctx.uninspectable_paths)
        accounted.update(pr_ctx.out_of_workdir_files)
        missing_paths = sorted(set(pr_ctx.all_changed_paths) - accounted)
        if missing_paths:
            result = GradeResult(
                verdict="REJECTED",
                status="UNACCOUNTED_CHANGES",
                reasons=[
                    "Changed path(s) unaccounted for in graded diff: "
                    + ", ".join(missing_paths),
                    *result.reasons,
                ],
                targeted_passed=False,
                regression_passed=result.regression_passed,
                unverified_report=result.unverified_report,
                files_touched=sorted(set(result.files_touched) | set(missing_paths)),
                risk_assessment=result.risk_assessment,
                audit_verdict=result.audit_verdict,
                proof_bundle=result.proof_bundle,
            )

    proof_path = write_proof_artifact(working_dir, result)
    card_md = render_grade_card_markdown(
        result,
        repo_id=repo_slug or working_dir.name,
        pr_number=pr_ctx.pr_number,
        base_sha=pr_ctx.base_sha,
        head_sha=pr_ctx.head_sha,
        all_changed_paths=pr_ctx.all_changed_paths,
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
    if result.verdict == "REJECTED" and result.diagnostic_logs:
        for label, tail in result.diagnostic_logs.items():
            cleaned = tail.strip()
            if cleaned:
                print(f"--- {label} ---\n{cleaned}", file=sys.stderr)
    if result.verdict == "CHECKS_PASSED":
        return 0
    if result.verdict == "NEEDS_APPROVAL":
        reason_text = "; ".join(result.reasons) or "High-risk change requires human approval"
        print(f"::warning title=PatchPilot Needs Approval::{reason_text}")
        return 1 if fail_on_needs_approval else 0
    return 1
