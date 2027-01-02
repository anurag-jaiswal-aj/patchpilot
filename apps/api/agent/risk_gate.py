from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import PurePosixPath

from agent.languages import shadowed_stdlib_or_package_name
from agent.policy import RepoPolicy, matches_any_glob, normalize_policy_path
from agent.schemas import AuditVerdict, RiskAssessment, RiskLevel

_AUTH_SECURITY_KEYWORDS = frozenset(
    {
        "auth",
        "authentication",
        "authorization",
        "security",
        "rbac",
        "jwt",
        "oauth",
        "session",
        "sessions",
        "permission",
        "permissions",
        "crypto",
        "secret",
        "secrets",
        "token",
        "tokens",
        "password",
        "passwords",
        "acl",
    }
)

_CONFIG_FILENAMES = frozenset(
    {
        "config.py",
        "settings.py",
        "pyproject.toml",
        "docker-compose.yml",
        "docker-compose.yaml",
        ".gitattributes",
        ".gitmodules",
    }
)

_BUILD_DEPLOY_FILENAMES = frozenset(
    {
        "setup.py",
        "setup.cfg",
        "makefile",
        "gnumakefile",
        "justfile",
        "procfile",
        "rakefile",
        "build.py",
        "deploy.py",
        "hatch_build.py",
        "noxfile.py",
        "tox.ini",
    }
)

_BUILD_DEPLOY_SUFFIXES = frozenset({".sh", ".bash", ".zsh", ".ksh", ".ps1", ".bat", ".cmd"})

_CONFIG_SUFFIXES = frozenset({".toml", ".yaml", ".yml", ".ini", ".cfg"})
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def _path_tokens(path: PurePosixPath) -> set[str]:
    tokens: set[str] = set()
    for part in path.parts:
        for tok in _TOKEN_SPLIT_RE.split(part.lower()):
            if tok:
                tokens.add(tok)
    return tokens


def _is_auth_or_security(path: PurePosixPath) -> bool:
    return bool(_path_tokens(path) & _AUTH_SECURITY_KEYWORDS)


def _is_migration(path: PurePosixPath) -> bool:
    lower_parts = [p.lower() for p in path.parts]
    lower_name = path.name.lower()
    if any(part in ("migrations", "alembic") for part in lower_parts[:-1]):
        return True
    return lower_name == "schema.sql" or lower_name.endswith(".sql")


def _is_github_workflow(path: PurePosixPath) -> bool:
    lower_posix = path.as_posix().lower()
    return lower_posix.startswith(".github/workflows/") or "/.github/workflows/" in lower_posix


def _is_env_config_or_ci(path: PurePosixPath) -> bool:
    lower_name = path.name.lower()
    if _is_github_workflow(path):
        return True
    if lower_name == ".env" or lower_name.startswith(".env."):
        return True
    if lower_name.startswith("dockerfile"):
        return True
    if lower_name in _CONFIG_FILENAMES:
        return True
    return path.suffix.lower() in _CONFIG_SUFFIXES


def _is_build_or_deploy_script(path: PurePosixPath) -> bool:
    lower_name = path.name.lower()
    if lower_name in _BUILD_DEPLOY_FILENAMES:
        return True
    return path.suffix.lower() in _BUILD_DEPLOY_SUFFIXES


_SUSPICIOUS_HOOK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("os._exit(", re.compile(r"\bos\._exit\s*\(")),
    ("sys.exit(", re.compile(r"\bsys\.exit\s*\(")),
    ("atexit.register", re.compile(r"\batexit\.register\b")),
    ("signal.raise_signal", re.compile(r"\bsignal\.raise_signal\b")),
    ("os.kill(", re.compile(r"\bos\.kill\s*\(")),
    ("process.exit(", re.compile(r"\bprocess\.exit\s*\(")),
    ("process.abort(", re.compile(r"\bprocess\.abort\s*\(")),
    ("process.kill(", re.compile(r"\bprocess\.kill\s*\(")),
    ("pytest.exit(", re.compile(r"\bpytest\.exit\s*\(")),
    ("pytest.skip(", re.compile(r"\bpytest\.skip\s*\(")),
    ("pytest.xfail(", re.compile(r"\bpytest\.xfail\s*\(")),
    ("pytest_sessionfinish", re.compile(r"\bpytest_sessionfinish\b")),
    ("pytest_collection_modifyitems", re.compile(r"\bpytest_collection_modifyitems\b")),
    ("pytest_runtest_makereport", re.compile(r"\bpytest_runtest_makereport\b")),
    ("unittest.skip", re.compile(r"\bunittest\.skip\b")),
    ("SkipTest", re.compile(r"\bSkipTest\b")),
    ("test.skip(", re.compile(r"\btest\.skip\s*\(")),
    ("it.skip(", re.compile(r"\bit\.skip\s*\(")),
    ("describe.skip(", re.compile(r"\bdescribe\.skip\s*\(")),
    (".only(", re.compile(r"\.(?:only)\s*\(")),
)


def detect_suspicious_runtime_hooks(unified_diff: str) -> list[str]:
    """Scan added non-comment diff lines for process-exit or test-framework hooks."""
    hits: list[str] = []
    seen: set[str] = set()
    for line in unified_diff.splitlines():
        if line.startswith("+++ ") or not line.startswith("+"):
            continue
        code = line[1:].strip()
        if not code or code.startswith(("#", "//", "/*", "*")):
            continue
        for label, pattern in _SUSPICIOUS_HOOK_PATTERNS:
            if label not in seen and pattern.search(code):
                seen.add(label)
                hits.append(label)
    return hits


def _extract_new_file_paths(unified_diff: str) -> list[str]:
    lines = unified_diff.replace("\r\n", "\n").splitlines()
    added_paths: list[str] = []
    for idx in range(len(lines) - 1):
        if lines[idx].strip() == "--- /dev/null" and lines[idx + 1].startswith("+++ "):
            raw_new = lines[idx + 1][4:].split("\t", 1)[0].strip()
            if raw_new.startswith("b/"):
                raw_new = raw_new[2:]
            if raw_new and raw_new != "/dev/null":
                added_paths.append(normalize_policy_path(raw_new))
    return added_paths


def _count_diff_lines(unified_diff: str) -> tuple[int, int]:
    added = 0
    deleted = 0
    for line in unified_diff.splitlines():
        if line.startswith(("+++ ", "--- ", "@@ ")):
            continue
        if line.startswith("+"):
            added += 1
        elif line.startswith("-"):
            deleted += 1
    return added, deleted


def assess_patch_risk(
    unified_diff: str,
    file_paths: Sequence[str],
    *,
    policy: RepoPolicy | None = None,
    policy_warnings: Sequence[str] = (),
    extra_reasons: Sequence[str] = (),
    audit_verdict: AuditVerdict | None = None,
    unverified_report: bool = False,
) -> RiskAssessment:
    active_policy = policy or RepoPolicy()
    unique_files = sorted({normalize_policy_path(p) for p in file_paths if p})
    lines_added, lines_deleted = _count_diff_lines(unified_diff)
    total_changed = lines_added + lines_deleted
    reasons: list[str] = []

    if policy_warnings:
        reasons.extend(policy_warnings)
    if extra_reasons:
        reasons.extend(extra_reasons)

    if active_policy.use_default_risk_rules:
        auth_files = [p for p in unique_files if _is_auth_or_security(PurePosixPath(p))]
        if auth_files:
            reasons.append(f"Touches auth/security file(s): {', '.join(auth_files)}")

        migration_files = [p for p in unique_files if _is_migration(PurePosixPath(p))]
        if migration_files:
            reasons.append(
                f"Touches database migration/SQL file(s): {', '.join(migration_files)}"
            )

        config_files = [p for p in unique_files if _is_env_config_or_ci(PurePosixPath(p))]
        if config_files:
            reasons.append(f"Touches env/config/CI file(s): {', '.join(config_files)}")

        script_files = [p for p in unique_files if _is_build_or_deploy_script(PurePosixPath(p))]
        if script_files:
            reasons.append(
                f"Touches build/deploy/install script(s): {', '.join(script_files)}"
            )
    else:
        workflow_files = [p for p in unique_files if _is_github_workflow(PurePosixPath(p))]
        if workflow_files:
            reasons.append(f"Touches env/config/CI file(s): {', '.join(workflow_files)}")

    if active_policy.require_approval_paths:
        for file_path in unique_files:
            matched_pattern = matches_any_glob(file_path, active_policy.require_approval_paths)
            if matched_pattern is not None:
                reasons.append(
                    f"Touches policy-protected path {file_path} (matched {matched_pattern})"
                )

    if lines_deleted > active_policy.max_lines_deleted:
        reasons.append(
            f"Deletes {lines_deleted} lines (> {active_policy.max_lines_deleted} threshold)"
        )

    if total_changed > active_policy.max_lines_changed:
        reasons.append(
            f"Changes {total_changed} total lines (> {active_policy.max_lines_changed} threshold)"
        )

    if len(unique_files) > active_policy.max_files_touched:
        reasons.append(
            f"Touches {len(unique_files)} files (> {active_policy.max_files_touched} threshold)"
        )

    if audit_verdict is not None:
        if audit_verdict.skipped:
            if active_policy.strict_audit:
                skip_detail = audit_verdict.skip_reason or "unavailable"
                reasons.append(f"Strict audit policy: audit skipped ({skip_detail})")
        elif not audit_verdict.approved or audit_verdict.severity == "HIGH":
            reviewer = f"{audit_verdict.auditor_provider}/{audit_verdict.auditor_model}"
            if audit_verdict.findings:
                for finding in audit_verdict.findings:
                    reasons.append(f"Cross-model auditor ({reviewer}): {finding}")
            else:
                reasons.append(
                    f"Cross-model auditor ({reviewer}) flagged severity={audit_verdict.severity} "
                    f"(approved={audit_verdict.approved})"
                )

    suspicious_hooks = detect_suspicious_runtime_hooks(unified_diff)
    if suspicious_hooks:
        reasons.append(
            "Adds process-exit or test-framework hook(s): "
            + ", ".join(suspicious_hooks)
        )

    for new_path in _extract_new_file_paths(unified_diff):
        shadowed_mod = shadowed_stdlib_or_package_name(new_path)
        if shadowed_mod is not None:
            shadow_reason = (
                f"SHADOWS_STDLIB_OR_PACKAGE: New module '{new_path}' shadows "
                f"stdlib or installed package '{shadowed_mod}'"
            )
            if shadow_reason not in reasons:
                reasons.append(shadow_reason)

    if unverified_report:
        reasons.append(
            "NO_STRUCTURED_REPORT: Test command does not emit a verified structured "
            "report; exit code alone is insufficient"
        )

    level = RiskLevel.HIGH if reasons else RiskLevel.LOW
    return RiskAssessment(
        level=level,
        reasons=reasons,
        files_touched=unique_files,
        lines_added=lines_added,
        lines_deleted=lines_deleted,
        total_changed_lines=total_changed,
    )
