from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from agent.policy import POLICY_FILENAMES
from sandbox.base import ExecutionResult, SandboxPathError, SandboxProvider
from sandbox.docker_impl import validate_relative_path

DEFAULT_MAX_FILE_BYTES = 262_144
DEFAULT_MAX_FILES = 500
_BINARY_SNIFF_BYTES = 8_192
_MAX_CAPTURED_TRACE_CHARS = 16_000

_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".tox",
        ".eggs",
        ".next",
        "htmlcov",
        "coverage",
    }
)


class LoadedWorkspace(BaseModel):
    model_config = ConfigDict(frozen=True)

    repo_id: str
    files: dict[str, str]
    skipped_count: int = 0
    truncated: bool = False
    warnings: list[str] = Field(default_factory=list)


def _is_excluded_dir(name: str) -> bool:
    return name in _EXCLUDED_DIRS or name.endswith(".egg-info")


def _is_dotenv_file(name: str) -> bool:
    lower = name.lower()
    return lower == ".env" or lower.startswith(".env.")


def _read_text_file(file_path: Path, *, max_file_bytes: int) -> tuple[str | None, str | None]:
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        return None, f"unreadable ({type(exc).__name__})"
    if size > max_file_bytes:
        return None, f"oversized ({size} bytes > {max_file_bytes})"
    try:
        raw = file_path.read_bytes()
    except OSError as exc:
        return None, f"unreadable ({type(exc).__name__})"
    if b"\x00" in raw[:_BINARY_SNIFF_BYTES]:
        return None, "binary"
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, "non-utf8"


def load_workspace(
    repo_dir: Path,
    *,
    repo_id: str | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files: int = DEFAULT_MAX_FILES,
) -> LoadedWorkspace:
    resolved = repo_dir.resolve()
    if not resolved.is_dir():
        raise FileNotFoundError(f"Repository directory does not exist: {resolved}")

    files: dict[str, str] = {}
    warnings: list[str] = []
    skipped_count = 0
    truncated = False

    # Prioritize policy files first so max_files truncation never drops repo rules.
    for policy_name in POLICY_FILENAMES:
        policy_path = resolved / policy_name
        if not policy_path.exists() or policy_path.is_symlink() or not policy_path.is_file():
            continue
        content, reason = _read_text_file(policy_path, max_file_bytes=max_file_bytes)
        if content is not None:
            files[policy_name] = content
        elif reason is not None:
            skipped_count += 1
            warnings.append(f"Skipped {policy_name}: {reason}")

    candidates: list[tuple[str, Path]] = []
    for entry in resolved.rglob("*"):
        rel = entry.relative_to(resolved)
        if any(_is_excluded_dir(part) for part in rel.parts[:-1]):
            continue
        if entry.is_symlink():
            if not entry.is_dir():
                skipped_count += 1
            continue
        if not entry.is_file():
            continue
        rel_posix = rel.as_posix()
        if rel_posix in files:
            continue
        if _is_dotenv_file(entry.name):
            skipped_count += 1
            continue
        try:
            normalized = validate_relative_path(rel_posix).as_posix()
        except SandboxPathError:
            skipped_count += 1
            continue
        candidates.append((normalized, entry))

    candidates.sort(key=lambda item: item[0])

    non_policy_loaded = 0
    for rel_posix, file_path in candidates:
        if non_policy_loaded >= max_files:
            truncated = True
            skipped_count += len(candidates) - (candidates.index((rel_posix, file_path)))
            warnings.append(
                f"Workspace file cap reached ({max_files} non-policy files); "
                "remaining files skipped"
            )
            break
        content, reason = _read_text_file(file_path, max_file_bytes=max_file_bytes)
        if content is None:
            skipped_count += 1
            if reason and "oversized" in reason:
                warnings.append(f"Skipped {rel_posix}: {reason}")
            continue
        files[rel_posix] = content
        non_policy_loaded += 1

    return LoadedWorkspace(
        repo_id=repo_id or resolved.name,
        files=files,
        skipped_count=skipped_count,
        truncated=truncated,
        warnings=warnings,
    )


def capture_failure_trace(
    workspace_files: dict[str, str],
    test_command: Sequence[str],
    sandbox: SandboxProvider,
    *,
    timeout_seconds: int = 60,
) -> tuple[str | None, ExecutionResult]:
    cmd = list(test_command)
    if not cmd:
        raise ValueError("test_command must not be empty")
    result = sandbox.run(workspace_files, cmd, timeout_seconds=timeout_seconds)
    if result.exit_code == 0 and not result.timed_out:
        return None, result
    parts = [part.strip() for part in (result.stdout, result.stderr) if part.strip()]
    combined = "\n".join(parts)
    if len(combined) > _MAX_CAPTURED_TRACE_CHARS:
        combined = f"{combined[:_MAX_CAPTURED_TRACE_CHARS]}\n... [truncated]"
    if not combined:
        combined = (
            f"Command {' '.join(cmd)} exited with code {result.exit_code}"
            + (" (timed out)" if result.timed_out else "")
        )
    return combined, result
