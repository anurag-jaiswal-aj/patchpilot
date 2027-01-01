from __future__ import annotations

import difflib
from collections.abc import Mapping, Sequence

from pydantic import BaseModel, ConfigDict, Field

from agent.languages import LanguageAdapter, is_any_test_path
from agent.policy import RepoPolicy, is_policy_file, matches_any_glob
from agent.schemas import FileEdit
from sandbox.base import SandboxPathError
from sandbox.docker_impl import validate_relative_path


class AnchoredFileEdit(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str = Field(description="Relative POSIX path of an existing non-test source file.")
    search: str = Field(
        description=(
            "Exact existing snippet (include 2-4 surrounding lines) matching exactly once."
        )
    )
    replace: str = Field(description="Replacement snippet for the matched search block.")


class PatchPlan(BaseModel):
    model_config = ConfigDict(frozen=True)

    rationale: str = Field(description="Brief root-cause explanation and summary of the fix.")
    edits: list[AnchoredFileEdit] = Field(
        min_length=1,
        description="Minimal list of anchored search/replace edits across source files.",
    )


class PatchApplyError(ValueError):
    """Raised when an anchored edit fails to apply; `retryable` marks anchor mismatches."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.retryable = retryable


def build_unified_diff(
    workspace_files: Mapping[str, str], patched_files: Mapping[str, str]
) -> str:
    chunks: list[str] = []
    for path in sorted(patched_files):
        old_lines = workspace_files[path].splitlines(keepends=True)
        new_lines = patched_files[path].splitlines(keepends=True)
        diff = difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{path}", tofile=f"b/{path}")
        chunks.extend(diff)
    return "".join(chunks)


def apply_anchored_edits(
    workspace_files: Mapping[str, str],
    edits: Sequence[AnchoredFileEdit | FileEdit],
    adapter: LanguageAdapter,
    policy: RepoPolicy,
) -> tuple[dict[str, str], str]:
    """Validate all edits atomically before applying anchored hunks or legacy full-file edits."""
    if not edits:
        raise PatchApplyError("Patch proposal contains no edits", retryable=True)

    # Phase 1: Validate every target path and edit shape BEFORE mutating any content.
    normalized_edits: list[tuple[str, AnchoredFileEdit | FileEdit]] = []
    seen_full_file_paths: set[str] = set()
    for edit in edits:
        try:
            normalized = validate_relative_path(edit.path).as_posix()
        except SandboxPathError as exc:
            raise PatchApplyError(
                f"Rejected unsafe edit path {edit.path!r}", retryable=False
            ) from exc
        if normalized not in workspace_files:
            raise PatchApplyError(
                f"Edit target does not exist in workspace: {normalized}. "
                "Use an exact relative POSIX path shown under Relevant Files.",
                retryable=True,
            )
        if adapter.is_test_file(normalized) or is_any_test_path(normalized):
            raise PatchApplyError(f"Refusing to modify test file: {normalized}", retryable=False)
        if is_policy_file(normalized):
            raise PatchApplyError(f"Refusing to modify policy file: {normalized}", retryable=False)
        if adapter.is_protected_config(normalized):
            raise PatchApplyError(
                f"Refusing to modify protected config file: {normalized}", retryable=False
            )
        if policy.forbidden_paths:
            matched = matches_any_glob(normalized, policy.forbidden_paths)
            if matched is not None:
                raise PatchApplyError(
                    f"Refusing to modify forbidden path: {normalized} (matched {matched})",
                    retryable=False,
                )

        if isinstance(edit, AnchoredFileEdit):
            if not edit.search:
                raise PatchApplyError(
                    f"Empty search anchor for {normalized}; include 2-3 surrounding context lines.",
                    retryable=True,
                )
        else:
            has_anchored = edit.search is not None or edit.replace is not None
            has_full = edit.updated_content is not None
            if has_anchored:
                if not edit.search or edit.replace is None:
                    raise PatchApplyError(
                        f"Incomplete search/replace edit for {normalized}; provide non-empty "
                        "'search' (with 2-3 context lines) and 'replace'.",
                        retryable=True,
                    )
            elif has_full:
                if normalized in seen_full_file_paths:
                    raise PatchApplyError(
                        f"Duplicate edit target in proposal: {normalized}", retryable=False
                    )
                seen_full_file_paths.add(normalized)
            else:
                raise PatchApplyError(
                    f"Edit for {normalized} must provide search/replace or updated_content.",
                    retryable=True,
                )

        normalized_edits.append((normalized, edit))

    # Phase 2: Apply atomically onto working copies in memory.
    working: dict[str, str] = {}
    for normalized, edit in normalized_edits:
        current = working.get(normalized, workspace_files[normalized])
        if isinstance(edit, AnchoredFileEdit) or (
            edit.search is not None and edit.replace is not None
        ):
            assert edit.search is not None and edit.replace is not None
            count = current.count(edit.search)
            if count == 0:
                raise PatchApplyError(
                    f"Search anchor not found in {normalized}. "
                    "Copy exact lines including 2-3 surrounding context lines.",
                    retryable=True,
                )
            if count > 1:
                raise PatchApplyError(
                    f"Search anchor matched {count} locations in {normalized} (must match "
                    "exactly 1). Include 2-3 additional surrounding context lines.",
                    retryable=True,
                )
            working[normalized] = current.replace(edit.search, edit.replace, 1)
        else:
            assert isinstance(edit, FileEdit) and edit.updated_content is not None
            working[normalized] = edit.updated_content

    unified_diff = build_unified_diff(workspace_files, working)
    return working, unified_diff
