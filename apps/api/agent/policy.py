from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

POLICY_FILENAMES: tuple[Literal[".patchpilot.yml", ".patchpilot.yaml"], ...] = (
    ".patchpilot.yml",
    ".patchpilot.yaml",
)
PolicySource = Literal[".patchpilot.yml", ".patchpilot.yaml", "defaults"]


class RepoPolicy(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    max_files_touched: int = Field(default=3, ge=1)
    max_lines_changed: int = Field(default=120, ge=1)
    max_lines_deleted: int = Field(default=40, ge=0)
    use_default_risk_rules: bool = True
    require_approval_paths: list[str] = Field(default_factory=list)
    forbidden_paths: list[str] = Field(default_factory=list)
    max_retries: int = Field(default=3, ge=1, le=3)
    flaky_check_runs: int = Field(default=1, ge=1, le=2)
    enable_cross_model_audit: bool = True
    strict_audit: bool = False
    dedup_window_minutes: int = Field(default=60, ge=0, le=1440)
    max_prs_per_day: int = Field(default=5, ge=1, le=50)
    require_network_isolation: bool = False
    regression_command: str | None = None

    @field_validator("regression_command")
    @classmethod
    def _validate_regression_command(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        from agent.languages import validate_test_command

        validate_test_command(cleaned)
        return cleaned


class LoadedPolicy(BaseModel):
    model_config = ConfigDict(frozen=True)

    policy: RepoPolicy
    source: PolicySource
    policy_sha256: str
    warnings: list[str] = Field(default_factory=list)


def normalize_policy_path(raw: str) -> str:
    cleaned = raw.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def is_policy_file(path: str) -> bool:
    return normalize_policy_path(path) in POLICY_FILENAMES


def _canonical_policy_sha256(policy: RepoPolicy) -> str:
    canonical = json.dumps(
        policy.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _compile_glob(pattern: str) -> re.Pattern[str]:
    normalized = normalize_policy_path(pattern.strip())
    if normalized.endswith("/"):
        normalized = f"{normalized}**"
    parts: list[str] = ["^"]
    idx = 0
    length = len(normalized)
    while idx < length:
        if normalized.startswith("**/", idx):
            parts.append("(?:.+/)?")
            idx += 3
        elif normalized.startswith("**", idx):
            parts.append(".*")
            idx += 2
        elif normalized[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif normalized[idx] == "?":
            parts.append("[^/]")
            idx += 1
        elif normalized[idx] == "[":
            end = normalized.find("]", idx + 1)
            if end == -1:
                parts.append(r"\[")
                idx += 1
            else:
                body = normalized[idx + 1 : end]
                if body.startswith("!"):
                    body = "^" + body[1:]
                elif body.startswith("^"):
                    body = r"\^" + body[1:]
                parts.append(f"[{body}]")
                idx = end + 1
        else:
            parts.append(re.escape(normalized[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def matches_any_glob(path: str, patterns: Sequence[str]) -> str | None:
    normalized = normalize_policy_path(path)
    for pattern in patterns:
        cleaned = pattern.strip()
        if not cleaned:
            continue
        if _compile_glob(cleaned).match(normalized) is not None:
            return cleaned
    return None


def _format_validation_error(exc: ValidationError) -> str:
    details: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(item) for item in err.get("loc", ())) or "root"
        details.append(f"{loc}: {err.get('msg', 'invalid value')}")
    return "; ".join(details)


def load_policy_from_workspace(workspace_files: Mapping[str, str]) -> LoadedPolicy:
    normalized_files: dict[str, str] = {
        normalize_policy_path(k): v for k, v in workspace_files.items()
    }
    found_name: Literal[".patchpilot.yml", ".patchpilot.yaml"] | None = None
    for candidate in POLICY_FILENAMES:
        if candidate in normalized_files:
            found_name = candidate
            break

    defaults = RepoPolicy()
    default_hash = _canonical_policy_sha256(defaults)
    if found_name is None:
        return LoadedPolicy(
            policy=defaults,
            source="defaults",
            policy_sha256=default_hash,
        )

    raw_text = normalized_files[found_name]
    try:
        loaded = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        warning = (
            f"Invalid {found_name} YAML ({type(exc).__name__}: {exc}); "
            "using default policy and escalating to HIGH risk"
        )
        return LoadedPolicy(
            policy=defaults,
            source="defaults",
            policy_sha256=default_hash,
            warnings=[warning],
        )

    if loaded is None:
        return LoadedPolicy(
            policy=defaults,
            source=found_name,
            policy_sha256=default_hash,
        )

    if not isinstance(loaded, dict):
        warning = (
            f"Invalid {found_name}: root value must be a YAML mapping; "
            "using default policy and escalating to HIGH risk"
        )
        return LoadedPolicy(
            policy=defaults,
            source="defaults",
            policy_sha256=default_hash,
            warnings=[warning],
        )

    try:
        policy = RepoPolicy.model_validate(loaded)
    except ValidationError as exc:
        warning = (
            f"Invalid {found_name} schema ({_format_validation_error(exc)}); "
            "using default policy and escalating to HIGH risk"
        )
        return LoadedPolicy(
            policy=defaults,
            source="defaults",
            policy_sha256=default_hash,
            warnings=[warning],
        )

    return LoadedPolicy(
        policy=policy,
        source=found_name,
        policy_sha256=_canonical_policy_sha256(policy),
    )
