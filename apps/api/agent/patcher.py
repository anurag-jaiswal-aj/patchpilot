from __future__ import annotations

import difflib
import re
import textwrap
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent.languages import LanguageAdapter, is_any_test_path, is_runner_shadowing_path
from agent.policy import RepoPolicy, is_policy_file, matches_any_glob
from agent.schemas import FileEdit, normalize_edit_aliases
from sandbox.base import SandboxPathError
from sandbox.docker_impl import validate_relative_path

AnchorTier = Literal[
    "exact",
    "rstrip_newline",
    "dedent_indent",
    "scoped_exact",
    "scoped_rstrip_newline",
    "scoped_dedent_indent",
]
_SCOPED_MARGIN_LINES = 20

_LINE_PREFIX_RE = re.compile(r"^\s*(?:L?(\d+)\s*\||L(\d+):) ?")
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")
_SOURCE_EXTS = frozenset({".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
_NEAREST_EXCERPT_LINES = 14
_MAX_CANDIDATE_WINDOWS = 40
_MAX_PATH_SUGGESTIONS = 8


class AnchoredFileEdit(BaseModel):
    model_config = ConfigDict(frozen=True)

    @model_validator(mode="before")
    @classmethod
    def _normalize_aliases(cls, value: Any) -> Any:
        return normalize_edit_aliases(value)

    path: str = Field(description="Relative POSIX path of an existing non-test source file.")
    start_line: int | None = Field(
        default=None,
        ge=1,
        description="Optional 1-indexed start line hint matching the FILE: line numbers.",
    )
    end_line: int | None = Field(
        default=None,
        ge=1,
        description="Optional 1-indexed end line hint matching the FILE: line numbers.",
    )
    search: str = Field(
        description=(
            "Compact existing snippet (3-8 distinctive lines, no line-number prefixes) "
            "matching uniquely once."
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
        is_new = path not in workspace_files
        old_lines = [] if is_new else workspace_files[path].splitlines(keepends=True)
        new_lines = patched_files[path].splitlines(keepends=True)
        fromfile = "/dev/null" if is_new else f"a/{path}"
        diff = difflib.unified_diff(old_lines, new_lines, fromfile=fromfile, tofile=f"b/{path}")
        chunks.extend(diff)
    return "".join(chunks)


def _strip_line_number_prefixes(text: str) -> tuple[str, bool]:
    """Strip uniform prompt line-number prefixes (e.g. '142 | ' or 'L142: ') when all match."""
    lines = text.splitlines()
    non_empty = [line for line in lines if line.strip()]
    if not non_empty:
        return text, False
    if not all(_LINE_PREFIX_RE.match(line) for line in non_empty):
        return text, False
    stripped = [
        _LINE_PREFIX_RE.sub("", line, count=1) if line.strip() else "" for line in lines
    ]
    trailing_nl = "\n" if text.endswith(("\n", "\r\n")) else ""
    return "\n".join(stripped) + trailing_nl, True


def _detect_newline(content: str) -> str:
    return "\r\n" if "\r\n" in content else "\n"


def _common_leading_indent(lines: Sequence[str]) -> str:
    indents = [line[: len(line) - len(line.lstrip(" \t"))] for line in lines if line.strip()]
    if not indents:
        return ""
    prefix = indents[0]
    for ind in indents[1:]:
        while not ind.startswith(prefix):
            prefix = prefix[:-1]
    return prefix


def _format_replacement_lines(
    repl_lines: Sequence[str],
    matched_slice: Sequence[str],
    default_nl: str,
) -> list[str]:
    if not repl_lines:
        return []
    last_had_nl = matched_slice[-1].endswith(("\r\n", "\n"))
    out: list[str] = []
    for idx, line in enumerate(repl_lines):
        if idx < len(repl_lines) - 1:
            out.append(line + default_nl)
        else:
            out.append(line + (default_nl if last_had_nl else ""))
    return out


def _substring_match_lines(content: str, needle: str) -> list[int]:
    lines: list[int] = []
    pos = 0
    while True:
        found = content.find(needle, pos)
        if found < 0:
            break
        lines.append(content[:found].count("\n") + 1)
        pos = found + max(len(needle), 1)
    return lines


def _format_line_list(line_numbers: Sequence[int]) -> str:
    shown = ", ".join(f"L{n}" for n in line_numbers[:10])
    if len(line_numbers) > 10:
        return f"{shown}, +{len(line_numbers) - 10} more"
    return shown


def _format_excerpt(path: str, target_raw: Sequence[str], start_idx: int, end_idx: int) -> str:
    lo = max(0, start_idx)
    hi = min(len(target_raw), end_idx)
    rendered = "\n".join(f"{idx + 1} | {target_raw[idx]}" for idx in range(lo, hi))
    return f"Nearest snippet in {path} (L{lo + 1}-L{hi}):\n{rendered}"


def _find_nearest_snippet_excerpt(
    path: str, target_raw: Sequence[str], search_lines: Sequence[str]
) -> str:
    total = len(target_raw)
    if total == 0:
        return ""
    search_non_empty = [line.strip() for line in search_lines if line.strip()]
    if not search_non_empty:
        return ""

    target_stripped = [line.strip() for line in target_raw]
    win_len = min(max(len(search_lines), 1), total)
    search_text = "\n".join(search_non_empty)

    max_start = total - win_len
    if max_start <= 250:
        candidates = list(range(max_start + 1))
    else:
        search_set = set(search_non_empty)
        search_tokens = {
            tok for tok in _TOKEN_RE.findall(search_text.lower()) if len(tok) >= 3
        }
        line_scores: list[tuple[float, int]] = []
        for idx, text in enumerate(target_stripped):
            if not text:
                continue
            score = 0.0
            if text in search_set:
                score += 10.0
            elif text == search_non_empty[0]:
                score += 6.0
            if search_tokens:
                line_tokens = set(_TOKEN_RE.findall(text.lower()))
                overlap = len(search_tokens & line_tokens)
                if overlap:
                    score += overlap / len(search_tokens)
            if score > 0:
                line_scores.append((score, idx))
        line_scores.sort(key=lambda item: (-item[0], item[1]))
        seen_starts: set[int] = set()
        candidates = []
        half = win_len // 2
        for _score, line_idx in line_scores:
            for offset in (0, half):
                cand = max(0, min(max_start, line_idx - offset))
                if cand not in seen_starts:
                    seen_starts.add(cand)
                    candidates.append(cand)
                if len(candidates) >= _MAX_CANDIDATE_WINDOWS:
                    break
            if len(candidates) >= _MAX_CANDIDATE_WINDOWS:
                break
        if not candidates:
            candidates = [0]

    best_start = 0
    best_ratio = -1.0
    for start in candidates:
        window_text = "\n".join(
            line for line in target_stripped[start : start + win_len] if line
        )
        if not window_text:
            continue
        ratio = difflib.SequenceMatcher(None, search_text, window_text).ratio()
        if ratio > best_ratio:
            best_ratio = ratio
            best_start = start

    if best_ratio < 0.15:
        first = search_non_empty[0]
        fallback_idx: int | None = None
        for idx, line in enumerate(target_stripped):
            if line == first:
                fallback_idx = idx
                break
        if fallback_idx is None:
            for idx, line in enumerate(target_stripped):
                if first in line or (len(line) >= 6 and line in first):
                    fallback_idx = idx
                    break
        if fallback_idx is None:
            best_line_ratio = -1.0
            for idx, line in enumerate(target_stripped):
                if not line:
                    continue
                lr = difflib.SequenceMatcher(None, first, line).ratio()
                if lr > best_line_ratio:
                    best_line_ratio = lr
                    fallback_idx = idx
        if fallback_idx is not None:
            best_start = max(0, min(max_start, fallback_idx))

    center = best_start + (win_len // 2)
    lo = max(0, center - (_NEAREST_EXCERPT_LINES // 2))
    hi = min(total, lo + _NEAREST_EXCERPT_LINES)
    lo = max(0, hi - _NEAREST_EXCERPT_LINES)
    return _format_excerpt(path, target_raw, lo, hi)


def _suggest_workspace_paths(
    requested: str,
    workspace_files: Mapping[str, str],
    adapter: LanguageAdapter,
    policy: RepoPolicy,
    *,
    limit: int = _MAX_PATH_SUGGESTIONS,
) -> list[str]:
    req_path = PurePosixPath(requested.replace("\\", "/"))
    req_name = req_path.name.lower()
    req_stem = req_path.stem.lower()
    req_parts = [part.lower() for part in req_path.parts if part not in {"", "."}]
    req_tokens = {tok for tok in _TOKEN_RE.findall(requested.lower()) if len(tok) >= 2}

    scored: list[tuple[float, str]] = []
    for candidate in workspace_files:
        if adapter.is_test_file(candidate) or is_any_test_path(candidate):
            continue
        if is_policy_file(candidate) or adapter.is_protected_config(candidate):
            continue
        if policy.forbidden_paths and matches_any_glob(candidate, policy.forbidden_paths):
            continue
        cand_path = PurePosixPath(candidate)
        cand_name = cand_path.name.lower()
        cand_stem = cand_path.stem.lower()
        cand_parts = [part.lower() for part in cand_path.parts if part not in {"", "."}]
        cand_tokens = {tok for tok in _TOKEN_RE.findall(candidate.lower()) if len(tok) >= 2}

        score = 0.0
        if req_name and cand_name == req_name:
            score += 10.0
        suffix_overlap = 0
        for rp, cp in zip(reversed(req_parts), reversed(cand_parts), strict=False):
            if rp == cp:
                suffix_overlap += 1
            else:
                break
        score += suffix_overlap * 3.0
        if req_stem and cand_stem:
            score += difflib.SequenceMatcher(None, req_stem, cand_stem).ratio() * 4.0
        score += float(len(req_tokens & cand_tokens))
        if cand_path.suffix.lower() in _SOURCE_EXTS:
            score += 0.5
        scored.append((score, candidate))

    scored.sort(key=lambda item: (-item[0], item[1]))
    return [path for _score, path in scored[:limit]]


def _has_uniform_replace_prefixes(text: str) -> bool:
    lines = text.splitlines()
    non_empty = [line for line in lines if line.strip()]
    if not non_empty:
        return False
    nums: list[int] = []
    has_l_colon = False
    for line in non_empty:
        match = _LINE_PREFIX_RE.match(line)
        if match is None:
            return False
        if match.group(2) is not None:
            has_l_colon = True
            nums.append(int(match.group(2)))
        else:
            nums.append(int(match.group(1)))
    if has_l_colon:
        return True
    return len(nums) >= 2 and all(b == a + 1 for a, b in zip(nums, nums[1:], strict=False))


def suggest_workspace_paths(
    requested: str,
    workspace_files: Mapping[str, str],
    adapter: LanguageAdapter,
    policy: RepoPolicy,
    *,
    limit: int = _MAX_PATH_SUGGESTIONS,
) -> list[str]:
    return _suggest_workspace_paths(
        requested, workspace_files, adapter, policy, limit=limit
    )


@dataclass(frozen=True)
class _MatchResult:
    status: Literal["matched", "ambiguous", "none"]
    updated: str = ""
    tier: AnchorTier | None = None
    ambiguous_lines: list[int] = field(default_factory=list)


def _match_and_apply_in_lines(
    *,
    normalized: str,
    target_lines: Sequence[str],
    default_nl: str,
    search_clean: str,
    replace_clean: str,
    line_offset: int,
    scoped: bool,
) -> _MatchResult:
    target_text = "".join(target_lines)
    tier_prefix = "scoped_" if scoped else ""

    # Tier 1: Exact substring match within slice.
    count = target_text.count(search_clean)
    if count == 1:
        updated = target_text.replace(search_clean, replace_clean, 1)
        tier: AnchorTier = "scoped_exact" if scoped else "exact"
        return _MatchResult(status="matched", updated=updated, tier=tier)
    if count > 1:
        rel_lines = _substring_match_lines(target_text, search_clean)
        return _MatchResult(
            status="ambiguous",
            ambiguous_lines=[ln + line_offset for ln in rel_lines],
        )

    search_lines = search_clean.splitlines()
    replace_lines = replace_clean.splitlines()
    win_len = len(search_lines)
    if win_len == 0 or win_len > len(target_lines):
        return _MatchResult(status="none")

    target_raw = [line.rstrip("\r\n") for line in target_lines]
    target_norm = [line.rstrip(" \t\r\n") for line in target_lines]

    # Tier 2: Trailing-whitespace and CRLF/LF normalized line-exact match.
    search_norm = [line.rstrip(" \t") for line in search_lines]
    tier2_matches = [
        idx
        for idx in range(len(target_norm) - win_len + 1)
        if target_norm[idx : idx + win_len] == search_norm
    ]
    if len(tier2_matches) == 1:
        start = tier2_matches[0]
        matched_slice = target_lines[start : start + win_len]
        repl_formatted = _format_replacement_lines(replace_lines, matched_slice, default_nl)
        updated = "".join(
            list(target_lines[:start]) + repl_formatted + list(target_lines[start + win_len :])
        )
        t2_tier: AnchorTier = "scoped_rstrip_newline" if tier_prefix else "rstrip_newline"
        return _MatchResult(status="matched", updated=updated, tier=t2_tier)
    if len(tier2_matches) > 1:
        return _MatchResult(
            status="ambiguous",
            ambiguous_lines=[idx + 1 + line_offset for idx in tier2_matches],
        )

    # Tier 3: Indentation-tolerant structural match (exact relative indentation).
    if any(line.strip() for line in search_lines):
        dedented_search = [
            line.rstrip(" \t") if line.strip() else ""
            for line in textwrap.dedent("\n".join(search_lines)).splitlines()
        ]
        first_idx = next(idx for idx, line in enumerate(dedented_search) if line)
        first_stripped = dedented_search[first_idx]
        target_stripped = [line.strip() for line in target_raw]

        tier3_matches: list[tuple[int, str]] = []
        for start in range(len(target_raw) - win_len + 1):
            if target_stripped[start + first_idx] != first_stripped:
                continue
            window = target_raw[start : start + win_len]
            base_indent = _common_leading_indent(window)
            norm_window = [
                line[len(base_indent) :].rstrip(" \t") if line.strip() else ""
                for line in window
            ]
            if norm_window == dedented_search:
                tier3_matches.append((start, base_indent))

        if len(tier3_matches) == 1:
            start, base_indent = tier3_matches[0]
            dedented_replace = textwrap.dedent("\n".join(replace_lines)).splitlines()
            reindented = [
                (base_indent + line) if line.strip() else "" for line in dedented_replace
            ]
            matched_slice = target_lines[start : start + win_len]
            repl_formatted = _format_replacement_lines(reindented, matched_slice, default_nl)
            updated = "".join(
                list(target_lines[:start]) + repl_formatted + list(target_lines[start + win_len :])
            )
            t3_tier: AnchorTier = "scoped_dedent_indent" if tier_prefix else "dedent_indent"
            return _MatchResult(status="matched", updated=updated, tier=t3_tier)
        if len(tier3_matches) > 1:
            return _MatchResult(
                status="ambiguous",
                ambiguous_lines=[idx + 1 + line_offset for idx, _indent in tier3_matches],
            )

    del normalized
    return _MatchResult(status="none")


def _apply_single_anchored_edit(
    normalized: str,
    current: str,
    raw_search: str,
    raw_replace: str,
    *,
    start_line: int | None = None,
    end_line: int | None = None,
) -> tuple[str, AnchorTier]:
    target_lines = current.splitlines(keepends=True)
    target_raw = [line.rstrip("\r\n") for line in target_lines]
    default_nl = _detect_newline(current)

    # Check raw exact substring inside scoped window (when hinted) or full file first.
    if start_line is None and current.count(raw_search) == 1:
        repl = raw_replace
        if _has_uniform_replace_prefixes(raw_replace):
            repl, _ = _strip_line_number_prefixes(raw_replace)
        return current.replace(raw_search, repl, 1), "exact"

    search_clean, search_stripped = _strip_line_number_prefixes(raw_search)
    replace_clean, _replace_stripped = _strip_line_number_prefixes(raw_replace)
    if not search_stripped:
        search_clean = raw_search
        if not _has_uniform_replace_prefixes(raw_replace):
            replace_clean = raw_replace

    if search_stripped and not search_clean.strip():
        raise PatchApplyError(
            f"Empty search anchor for {normalized} after stripping line-number prefixes; "
            "include 3-8 distinctive lines without prefixes.",
            retryable=True,
        )

    search_lines = search_clean.splitlines()

    # Scoped 3-tier matching first when start_line is provided.
    if start_line is not None and target_lines:
        clamped_start = max(1, min(start_line, len(target_lines)))
        eff_end = (
            end_line
            if end_line is not None and end_line >= clamped_start
            else clamped_start + max(len(search_lines), 1) - 1
        )
        scoped_lo = max(0, clamped_start - 1 - _SCOPED_MARGIN_LINES)
        scoped_hi = min(len(target_lines), eff_end + _SCOPED_MARGIN_LINES)
        scoped_slice = target_lines[scoped_lo:scoped_hi]

        raw_scoped_res = _match_and_apply_in_lines(
            normalized=normalized,
            target_lines=scoped_slice,
            default_nl=default_nl,
            search_clean=raw_search if search_stripped else search_clean,
            replace_clean=(
                raw_replace
                if search_stripped and not _has_uniform_replace_prefixes(raw_replace)
                else replace_clean
            ),
            line_offset=scoped_lo,
            scoped=True,
        )
        if raw_scoped_res.status == "matched" and raw_scoped_res.tier is not None:
            return (
                "".join(target_lines[:scoped_lo])
                + raw_scoped_res.updated
                + "".join(target_lines[scoped_hi:]),
                raw_scoped_res.tier,
            )
        if search_stripped:
            scoped_res = _match_and_apply_in_lines(
                normalized=normalized,
                target_lines=scoped_slice,
                default_nl=default_nl,
                search_clean=search_clean,
                replace_clean=replace_clean,
                line_offset=scoped_lo,
                scoped=True,
            )
            if scoped_res.status == "ambiguous":
                raise PatchApplyError(
                    f"Search anchor matched {len(scoped_res.ambiguous_lines)} locations in "
                    f"{normalized} ({_format_line_list(scoped_res.ambiguous_lines)}; "
                    "must match exactly 1). Include 2-3 additional surrounding context lines.",
                    retryable=True,
                )
            if scoped_res.status == "matched" and scoped_res.tier is not None:
                return (
                    "".join(target_lines[:scoped_lo])
                    + scoped_res.updated
                    + "".join(target_lines[scoped_hi:]),
                    scoped_res.tier,
                )
        elif raw_scoped_res.status == "ambiguous":
            raise PatchApplyError(
                f"Search anchor matched {len(raw_scoped_res.ambiguous_lines)} locations in "
                f"{normalized} ({_format_line_list(raw_scoped_res.ambiguous_lines)}; "
                "must match exactly 1). Include 2-3 additional surrounding context lines.",
                retryable=True,
            )

    # Full-file 3-tier fallback.
    full_res = _match_and_apply_in_lines(
        normalized=normalized,
        target_lines=target_lines,
        default_nl=default_nl,
        search_clean=search_clean,
        replace_clean=replace_clean,
        line_offset=0,
        scoped=False,
    )
    if full_res.status == "ambiguous":
        raise PatchApplyError(
            f"Search anchor matched {len(full_res.ambiguous_lines)} locations in {normalized} "
            f"({_format_line_list(full_res.ambiguous_lines)}; must match exactly 1). "
            "Include 2-3 additional surrounding context lines.",
            retryable=True,
        )
    if full_res.status == "matched" and full_res.tier is not None:
        return full_res.updated, full_res.tier

    excerpt = _find_nearest_snippet_excerpt(normalized, target_raw, search_lines)
    hints: list[str] = []
    if excerpt:
        hints.append(excerpt)
    if start_line is not None and target_raw:
        hint_lo = max(0, min(start_line - 1, len(target_raw) - 1) - 6)
        hint_hi = min(len(target_raw), hint_lo + _NEAREST_EXCERPT_LINES)
        hint_lo = max(0, hint_hi - _NEAREST_EXCERPT_LINES)
        hint_block = "\n".join(f"{idx + 1} | {target_raw[idx]}" for idx in range(hint_lo, hint_hi))
        around_text = (
            f"Lines around requested start_line L{start_line} in {normalized} "
            f"(L{hint_lo + 1}-L{hint_hi}):\n{hint_block}"
        )
        if f"(L{hint_lo + 1}-L{hint_hi})" not in excerpt:
            hints.append(around_text)
    hint = ("\n\n" + "\n\n".join(hints)) if hints else ""
    raise PatchApplyError(
        f"Search anchor not found in {normalized}. "
        "Keep search anchors compact (3-8 distinctive lines) without line-number prefixes, "
        "and include matching start_line/end_line."
        f"{hint}",
        retryable=True,
    )


def apply_anchored_edits_with_stats(
    workspace_files: Mapping[str, str],
    edits: Sequence[AnchoredFileEdit | FileEdit],
    adapter: LanguageAdapter,
    policy: RepoPolicy,
) -> tuple[dict[str, str], str, dict[AnchorTier, int]]:
    """Validate and apply anchored hunks or legacy full-file edits atomically with tier stats."""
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
            suggestions = _suggest_workspace_paths(
                normalized, workspace_files, adapter, policy
            )
            if suggestions:
                listed = "\n".join(f"- {cand}" for cand in suggestions)
                detail = (
                    f"Closest existing source files in workspace:\n{listed}\n"
                    "Use an exact relative POSIX path shown above or in FILE: headers."
                )
            else:
                detail = "Use an exact relative POSIX path shown in FILE: headers."
            raise PatchApplyError(
                f"Edit target does not exist in workspace: {normalized}.\n{detail}",
                retryable=True,
            )
        if adapter.is_test_file(normalized) or is_any_test_path(normalized):
            raise PatchApplyError(f"Refusing to modify test file: {normalized}", retryable=False)
        if is_runner_shadowing_path(normalized):
            raise PatchApplyError(
                f"Refusing to modify runner-shadowing file: {normalized}", retryable=False
            )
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
            if not edit.search or not edit.search.strip():
                raise PatchApplyError(
                    f"Empty search anchor for {normalized}; include 3-8 distinctive lines.",
                    retryable=True,
                )
        else:
            has_anchored = edit.search is not None or edit.replace is not None
            has_full = edit.updated_content is not None
            if has_anchored:
                if not edit.search or edit.replace is None:
                    raise PatchApplyError(
                        f"Incomplete search/replace edit for {normalized}; provide non-empty "
                        "'search' (3-8 distinctive lines) and 'replace'.\n"
                        "Example valid edit JSON:\n"
                        "{\n"
                        f'  "path": "{normalized}", "start_line": 120, "end_line": 126,\n'
                        '  "search": "exact 3-8 lines", "replace": "updated lines"\n'
                        "}",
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
                    f"Edit for {normalized} must provide search/replace or updated_content.\n"
                    "Example valid edit JSON:\n"
                    "{\n"
                    f'  "path": "{normalized}", "start_line": 120, "end_line": 126,\n'
                    '  "search": "exact 3-8 lines", "replace": "updated lines"\n'
                    "}",
                    retryable=True,
                )

        normalized_edits.append((normalized, edit))

    # Phase 2: Apply atomically onto working copies in memory.
    working: dict[str, str] = {}
    tier_counts: dict[AnchorTier, int] = {}
    for normalized, edit in normalized_edits:
        current = working.get(normalized, workspace_files[normalized])
        if isinstance(edit, AnchoredFileEdit) or (
            edit.search is not None and edit.replace is not None
        ):
            assert edit.search is not None and edit.replace is not None
            updated, tier = _apply_single_anchored_edit(
                normalized,
                current,
                edit.search,
                edit.replace,
                start_line=edit.start_line,
                end_line=edit.end_line,
            )
            working[normalized] = updated
            tier_counts[tier] = tier_counts.get(tier, 0) + 1
        else:
            assert isinstance(edit, FileEdit) and edit.updated_content is not None
            working[normalized] = edit.updated_content

    unified_diff = build_unified_diff(workspace_files, working)
    return working, unified_diff, tier_counts


def apply_anchored_edits(
    workspace_files: Mapping[str, str],
    edits: Sequence[AnchoredFileEdit | FileEdit],
    adapter: LanguageAdapter,
    policy: RepoPolicy,
) -> tuple[dict[str, str], str]:
    """Validate all edits atomically before applying anchored hunks or legacy full-file edits."""
    working, unified_diff, _tiers = apply_anchored_edits_with_stats(
        workspace_files, edits, adapter, policy
    )
    return working, unified_diff
