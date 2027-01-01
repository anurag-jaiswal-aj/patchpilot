from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from pathlib import PurePosixPath

from agent.languages import is_any_test_path
from agent.policy import normalize_policy_path

_PY_TB_LINE_RE = re.compile(r'File "([^"]+)", line (\d+)')
_NODE_V8_FRAME_RE = re.compile(
    r"(?:at\s+(?:.+?\s+\()?|❯\s+)([^()\s]+?\.(?:[cm]?[jt]sx?)):(\d+):(\d+)\)?"
)
_NODE_IMPORT_RE = re.compile(
    r"""(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"](\.{1,2}/[^'"]+)['"]"""
    r"""|\b(?:require|import)\s*\(\s*['"](\.{1,2}/[^'"]+)['"]\s*\)"""
)
_NODE_RESOLVE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_NODE_INDEX_FILES = tuple(f"/index{ext}" for ext in _NODE_RESOLVE_EXTS)


def _match_workspace_path(raw_path: str, file_index: Mapping[str, str]) -> str | None:
    cleaned = raw_path.replace("\\", "/").strip()
    if not cleaned or cleaned.startswith("<") or cleaned.startswith("node:"):
        return None
    if any(
        bad in cleaned
        for bad in ("site-packages/", "dist-packages/", "node_modules/", "/lib/python")
    ):
        return None
    normalized = normalize_policy_path(cleaned)
    if normalized in file_index:
        return file_index[normalized]

    # Strip absolute sandbox/host prefixes like /vercel/sandbox/src/... or /workspace/src/...
    parts = [p for p in PurePosixPath(normalized.lstrip("/")).parts if p not in ("", ".")]
    for start_idx in range(len(parts)):
        candidate = "/".join(parts[start_idx:])
        if candidate in file_index:
            return file_index[candidate]
    return None


def extract_traceback_locations(
    trace: str,
    workspace_files: Mapping[str, str],
    language: str = "python",
) -> list[tuple[str, int]]:
    """Extract normalized in-repo (relative_path, line_number) pairs from traces."""
    if not trace or not workspace_files:
        return []
    file_index = {normalize_policy_path(k): k for k in workspace_files}
    locations: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()

    pattern = _NODE_V8_FRAME_RE if language == "node" else _PY_TB_LINE_RE
    for match in pattern.finditer(trace):
        raw_path = match.group(1)
        line_no = int(match.group(2))
        if line_no <= 0:
            continue
        matched = _match_workspace_path(raw_path, file_index)
        if matched is None or is_any_test_path(matched):
            continue
        key = (matched, line_no)
        if key not in seen:
            seen.add(key)
            locations.append(key)
    return locations


def _python_module_candidates(module_name: str, *, base_dir: PurePosixPath | None) -> list[str]:
    rel = module_name.replace(".", "/") if module_name else ""
    bases: list[str] = []
    if base_dir is not None:
        joined = (base_dir / rel).as_posix() if rel else base_dir.as_posix()
        joined = normalize_policy_path(joined)
        if joined and joined != ".":
            bases.append(joined)
    elif rel:
        bases.append(rel)
        bases.append(f"src/{rel}")

    candidates: list[str] = []
    for base in bases:
        candidates.append(f"{base}.py")
        candidates.append(f"{base}/__init__.py")
    return candidates


def _resolve_python_imports(
    file_path: str,
    content: str,
    file_index: Mapping[str, str],
) -> list[str]:
    try:
        tree = ast.parse(content, filename=file_path)
    except SyntaxError:
        return []

    current_norm = normalize_policy_path(file_path)
    current_dir = PurePosixPath(current_norm).parent
    resolved: list[str] = []
    seen: set[str] = set()

    def _add(cand: str) -> None:
        norm = normalize_policy_path(cand)
        target = file_index.get(norm)
        if target is None or normalize_policy_path(target) == current_norm:
            return
        if target not in seen:
            seen.add(target)
            resolved.append(target)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                for cand in _python_module_candidates(alias.name, base_dir=None):
                    _add(cand)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                base_dir = current_dir
                for _ in range(node.level - 1):
                    base_dir = base_dir.parent
                if node.module:
                    for cand in _python_module_candidates(node.module, base_dir=base_dir):
                        _add(cand)
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        sub = f"{node.module}.{alias.name}"
                        for cand in _python_module_candidates(sub, base_dir=base_dir):
                            _add(cand)
                else:
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        for cand in _python_module_candidates(alias.name, base_dir=base_dir):
                            _add(cand)
            elif node.module:
                for cand in _python_module_candidates(node.module, base_dir=None):
                    _add(cand)
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    sub = f"{node.module}.{alias.name}"
                    for cand in _python_module_candidates(sub, base_dir=None):
                        _add(cand)
    return resolved


def _resolve_node_imports(
    file_path: str,
    content: str,
    file_index: Mapping[str, str],
) -> list[str]:
    current_norm = normalize_policy_path(file_path)
    current_dir = PurePosixPath(current_norm).parent
    resolved: list[str] = []
    seen: set[str] = set()

    def _try_candidate(cand: str) -> bool:
        norm = normalize_policy_path(cand)
        target = file_index.get(norm)
        if target is None or normalize_policy_path(target) == current_norm:
            return False
        if target not in seen:
            seen.add(target)
            resolved.append(target)
        return True

    for match in _NODE_IMPORT_RE.finditer(content):
        spec = (match.group(1) or match.group(2) or "").strip()
        if not spec:
            continue
        joined = PurePosixPath(*current_dir.parts, *PurePosixPath(spec).parts)
        parts: list[str] = []
        for part in joined.parts:
            if part in ("", "."):
                continue
            if part == "..":
                if not parts:
                    parts = []
                    break
                parts.pop()
            else:
                parts.append(part)
        if not parts:
            continue
        base = "/".join(parts)
        if _try_candidate(base):
            continue
        # TypeScript ESM imports often write './foo.js' pointing to './foo.ts'.
        if base.endswith(".js"):
            stem = base[:-3]
            if any(_try_candidate(f"{stem}{ext}") for ext in (".ts", ".tsx", ".mts")):
                continue
        if any(_try_candidate(f"{base}{ext}") for ext in _NODE_RESOLVE_EXTS):
            continue
        for idx_suffix in _NODE_INDEX_FILES:
            if _try_candidate(f"{base}{idx_suffix}"):
                break

    return resolved


def resolve_local_imports(
    file_path: str,
    content: str,
    workspace_files: Mapping[str, str],
    language: str = "python",
) -> list[str]:
    """Resolve 1-hop relative/local imports present inside workspace_files."""
    if not content or not workspace_files:
        return []
    file_index = {normalize_policy_path(k): k for k in workspace_files}
    if language == "node":
        return _resolve_node_imports(file_path, content, file_index)
    return _resolve_python_imports(file_path, content, file_index)
