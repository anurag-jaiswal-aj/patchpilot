from __future__ import annotations

import ast
import json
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


def _strip_jsonc_comments(raw: str) -> str:
    """Strip // and /* */ comments and trailing commas from tsconfig JSONC safely."""
    out: list[str] = []
    idx = 0
    length = len(raw)
    in_string = False
    escape = False
    while idx < length:
        ch = raw[idx]
        nxt = raw[idx + 1] if idx + 1 < length else ""
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            idx += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            idx += 1
            continue
        if ch == "/" and nxt == "/":
            idx += 2
            while idx < length and raw[idx] != "\n":
                idx += 1
            continue
        if ch == "/" and nxt == "*":
            idx += 2
            while idx + 1 < length and not (raw[idx] == "*" and raw[idx + 1] == "/"):
                idx += 1
            idx += 2
            continue
        out.append(ch)
        idx += 1
    no_comments = "".join(out)
    return re.sub(r",\s*([}\]])", r"\1", no_comments)


def _load_tsconfig_aliases(
    file_index: Mapping[str, str],
    workspace_files: Mapping[str, str],
) -> tuple[str | None, list[tuple[str, list[str]]]]:
    tsconfig_key = file_index.get("tsconfig.json")
    if tsconfig_key is None:
        return None, []
    raw = workspace_files.get(tsconfig_key)
    if not raw:
        return None, []
    try:
        parsed = json.loads(_strip_jsonc_comments(raw))
    except (json.JSONDecodeError, TypeError):
        return None, []
    if not isinstance(parsed, Mapping):
        return None, []
    compiler = parsed.get("compilerOptions")
    if not isinstance(compiler, Mapping):
        return None, []
    raw_base = compiler.get("baseUrl")
    base_url = (
        normalize_policy_path(str(raw_base)).strip("/")
        if isinstance(raw_base, str)
        else None
    )
    if base_url == ".":
        base_url = ""

    paths_out: list[tuple[str, list[str]]] = []
    raw_paths = compiler.get("paths")
    if isinstance(raw_paths, Mapping):
        for pat, targets in raw_paths.items():
            if not isinstance(pat, str) or not isinstance(targets, list):
                continue
            valid_targets = [t for t in targets if isinstance(t, str) and t.strip()]
            if valid_targets:
                paths_out.append((pat.strip(), valid_targets))
    return base_url, paths_out


_NODE_ANY_IMPORT_RE = re.compile(
    r"""(?:import|export)\s+(?:[^'"]*?\s+from\s+)?['"]([^'"]+)['"]"""
    r"""|\b(?:require|import)\s*\(\s*['"]([^'"]+)['"]\s*\)"""
)


def _normalize_joined_parts(parts: tuple[str, ...]) -> str | None:
    cleaned: list[str] = []
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            if not cleaned:
                return None
            cleaned.pop()
        else:
            cleaned.append(part)
    return "/".join(cleaned) if cleaned else None


def _resolve_node_base_candidate(
    base: str,
    file_index: Mapping[str, str],
    current_norm: str,
    seen: set[str],
    resolved: list[str],
) -> bool:
    def _try(cand: str) -> bool:
        norm = normalize_policy_path(cand)
        target = file_index.get(norm)
        if target is None or normalize_policy_path(target) == current_norm:
            return False
        if target not in seen:
            seen.add(target)
            resolved.append(target)
        return True

    if _try(base):
        return True
    if base.endswith(".js"):
        stem = base[:-3]
        if any(_try(f"{stem}{ext}") for ext in (".ts", ".tsx", ".mts")):
            return True
    if any(_try(f"{base}{ext}") for ext in _NODE_RESOLVE_EXTS):
        return True
    return any(_try(f"{base}{idx_suffix}") for idx_suffix in _NODE_INDEX_FILES)


def _expand_tsconfig_spec(
    spec: str,
    base_url: str | None,
    paths: list[tuple[str, list[str]]],
) -> list[str]:
    candidates: list[str] = []
    prefix_base = PurePosixPath(base_url) if base_url else PurePosixPath()

    for pat, targets in paths:
        if "*" in pat:
            pre, post = pat.split("*", 1)
            if spec.startswith(pre) and spec.endswith(post):
                end_idx = len(spec) - len(post) if post else len(spec)
                matched = spec[len(pre) : end_idx]
                for target_pat in targets:
                    rel = target_pat.replace("*", matched, 1)
                    joined = _normalize_joined_parts(
                        (*prefix_base.parts, *PurePosixPath(rel).parts)
                    )
                    if joined:
                        candidates.append(joined)
        elif spec == pat:
            for target in targets:
                joined = _normalize_joined_parts(
                    (*prefix_base.parts, *PurePosixPath(target).parts)
                )
                if joined:
                    candidates.append(joined)

    if base_url is not None and not spec.startswith(("node:", "/")):
        joined = _normalize_joined_parts((*prefix_base.parts, *PurePosixPath(spec).parts))
        if joined:
            candidates.append(joined)
    return candidates


def _resolve_node_imports(
    file_path: str,
    content: str,
    file_index: Mapping[str, str],
    workspace_files: Mapping[str, str] | None = None,
) -> list[str]:
    current_norm = normalize_policy_path(file_path)
    current_dir = PurePosixPath(current_norm).parent
    resolved: list[str] = []
    seen: set[str] = set()
    base_url: str | None = None
    ts_paths: list[tuple[str, list[str]]] = []
    if workspace_files is not None:
        base_url, ts_paths = _load_tsconfig_aliases(file_index, workspace_files)

    has_aliases = base_url is not None or bool(ts_paths)
    pattern = _NODE_ANY_IMPORT_RE if has_aliases else _NODE_IMPORT_RE
    for match in pattern.finditer(content):
        spec = (match.group(1) or match.group(2) or "").strip()
        if not spec or spec.startswith(("node:", "http://", "https://")):
            continue
        if spec.startswith(("./", "../")):
            joined = _normalize_joined_parts(
                (*current_dir.parts, *PurePosixPath(spec).parts)
            )
            if joined:
                _resolve_node_base_candidate(joined, file_index, current_norm, seen, resolved)
        elif has_aliases:
            for cand in _expand_tsconfig_spec(spec, base_url, ts_paths):
                if _resolve_node_base_candidate(cand, file_index, current_norm, seen, resolved):
                    break

    return resolved


def resolve_local_imports(
    file_path: str,
    content: str,
    workspace_files: Mapping[str, str],
    language: str = "python",
) -> list[str]:
    """Resolve 1-hop relative and tsconfig-aliased local imports inside workspace_files."""
    if not content or not workspace_files:
        return []
    file_index = {normalize_policy_path(k): k for k in workspace_files}
    if language == "node":
        return _resolve_node_imports(file_path, content, file_index, workspace_files)
    return _resolve_python_imports(file_path, content, file_index)
