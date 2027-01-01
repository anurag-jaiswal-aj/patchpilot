from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import PurePosixPath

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
    }
)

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


def _is_env_config_or_ci(path: PurePosixPath) -> bool:
    lower_posix = path.as_posix().lower()
    lower_name = path.name.lower()
    if lower_posix.startswith(".github/workflows/") or "/.github/workflows/" in lower_posix:
        return True
    if lower_name == ".env" or lower_name.startswith(".env."):
        return True
    if lower_name.startswith("dockerfile"):
        return True
    if lower_name in _CONFIG_FILENAMES:
        return True
    return path.suffix.lower() in _CONFIG_SUFFIXES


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
    audit_verdict: AuditVerdict | None = None,
) -> RiskAssessment:
    active_policy = policy or RepoPolicy()
    unique_files = sorted({normalize_policy_path(p) for p in file_paths if p})
    lines_added, lines_deleted = _count_diff_lines(unified_diff)
    total_changed = lines_added + lines_deleted
    reasons: list[str] = []

    if policy_warnings:
        reasons.extend(policy_warnings)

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

    level = RiskLevel.HIGH if reasons else RiskLevel.LOW
    return RiskAssessment(
        level=level,
        reasons=reasons,
        files_touched=unique_files,
        lines_added=lines_added,
        lines_deleted=lines_deleted,
        total_changed_lines=total_changed,
    )
