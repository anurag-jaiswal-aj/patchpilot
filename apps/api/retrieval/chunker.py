from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Mapping
from pathlib import PurePosixPath

from retrieval.bm25 import build_search_text
from retrieval.schemas import ChunkKind, CodeChunk

_JS_TS_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_EXCLUDED_CHUNK_DIRS = frozenset({"node_modules", "dist", ".next", "coverage"})
_JS_TS_DECL_RE = re.compile(
    r"^(?:export\s+(?:default\s+)?)?"
    r"(?:(?:async\s+)?(function)\s+([A-Za-z_$][\w$]*)"
    r"|(class)\s+([A-Za-z_$][\w$]*)"
    r"|(interface|type|enum)\s+([A-Za-z_$][\w$]*)"
    r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*"
    r"(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*|function\b|class\b|\{|\[))"
)


def _compute_hash(file_path: str, symbol_name: str, content: str) -> str:
    digest = hashlib.sha256()
    digest.update(file_path.encode("utf-8"))
    digest.update(b"\x00")
    digest.update(symbol_name.encode("utf-8"))
    digest.update(b"\x00")
    digest.update(content.encode("utf-8"))
    return digest.hexdigest()


def _make_chunk(
    *,
    repo_id: str,
    file_path: str,
    symbol_name: str,
    chunk_kind: ChunkKind,
    start_line: int,
    end_line: int,
    content: str,
) -> CodeChunk:
    return CodeChunk(
        repo_id=repo_id,
        file_path=file_path,
        symbol_name=symbol_name,
        chunk_kind=chunk_kind,
        start_line=start_line,
        end_line=end_line,
        content=content,
        content_hash=_compute_hash(file_path, symbol_name, content),
        search_text=build_search_text(file_path, symbol_name, content),
    )


def _node_start_line(node: ast.stmt) -> int:
    decorators = getattr(node, "decorator_list", None)
    if decorators:
        return min(int(dec.lineno) for dec in decorators)
    return int(node.lineno)


def _window_chunks(
    *,
    repo_id: str,
    file_path: str,
    lines: list[str],
    window_lines: int,
    overlap_lines: int,
) -> list[CodeChunk]:
    if not lines:
        return []
    step = max(1, window_lines - overlap_lines)
    chunks: list[CodeChunk] = []
    start_idx = 0
    window_num = 1
    while start_idx < len(lines):
        end_idx = min(len(lines), start_idx + window_lines)
        snippet = "".join(lines[start_idx:end_idx])
        if snippet.strip():
            chunks.append(
                _make_chunk(
                    repo_id=repo_id,
                    file_path=file_path,
                    symbol_name=f"window_{window_num}",
                    chunk_kind="window",
                    start_line=start_idx + 1,
                    end_line=end_idx,
                    content=snippet,
                )
            )
            window_num += 1
        if end_idx >= len(lines):
            break
        start_idx += step
    return chunks


def _chunk_python_file(
    *,
    repo_id: str,
    file_path: str,
    content: str,
    window_lines: int,
    overlap_lines: int,
    max_class_lines: int,
) -> list[CodeChunk]:
    lines = content.splitlines(keepends=True)
    if not lines:
        return []
    try:
        tree = ast.parse(content, filename=file_path)
    except SyntaxError:
        return _window_chunks(
            repo_id=repo_id,
            file_path=file_path,
            lines=lines,
            window_lines=window_lines,
            overlap_lines=overlap_lines,
        )

    chunks: list[CodeChunk] = []
    header_lines: list[tuple[int, str]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = _node_start_line(node)
            end = int(node.end_lineno or start)
            chunks.append(
                _make_chunk(
                    repo_id=repo_id,
                    file_path=file_path,
                    symbol_name=node.name,
                    chunk_kind="function",
                    start_line=start,
                    end_line=end,
                    content="".join(lines[start - 1 : end]),
                )
            )
        elif isinstance(node, ast.ClassDef):
            start = _node_start_line(node)
            end = int(node.end_lineno or start)
            methods = [
                member
                for member in node.body
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
            ]
            if end - start + 1 > max_class_lines and methods:
                first_method_start = min(_node_start_line(m) for m in methods)
                if first_method_start > start:
                    chunks.append(
                        _make_chunk(
                            repo_id=repo_id,
                            file_path=file_path,
                            symbol_name=node.name,
                            chunk_kind="class",
                            start_line=start,
                            end_line=first_method_start - 1,
                            content="".join(lines[start - 1 : first_method_start - 1]),
                        )
                    )
                for member in methods:
                    m_start = _node_start_line(member)
                    m_end = int(member.end_lineno or m_start)
                    chunks.append(
                        _make_chunk(
                            repo_id=repo_id,
                            file_path=file_path,
                            symbol_name=f"{node.name}.{member.name}",
                            chunk_kind="function",
                            start_line=m_start,
                            end_line=m_end,
                            content="".join(lines[m_start - 1 : m_end]),
                        )
                    )
            else:
                chunks.append(
                    _make_chunk(
                        repo_id=repo_id,
                        file_path=file_path,
                        symbol_name=node.name,
                        chunk_kind="class",
                        start_line=start,
                        end_line=end,
                        content="".join(lines[start - 1 : end]),
                    )
                )
        else:
            start = _node_start_line(node)
            end = int(node.end_lineno or start)
            for line_no in range(start, end + 1):
                header_lines.append((line_no, lines[line_no - 1]))

    if header_lines:
        header_text = "".join(text for _, text in header_lines)
        if header_text.strip():
            chunks.insert(
                0,
                _make_chunk(
                    repo_id=repo_id,
                    file_path=file_path,
                    symbol_name="<module>",
                    chunk_kind="module",
                    start_line=header_lines[0][0],
                    end_line=header_lines[-1][0],
                    content=header_text,
                ),
            )

    if not chunks:
        return _window_chunks(
            repo_id=repo_id,
            file_path=file_path,
            lines=lines,
            window_lines=window_lines,
            overlap_lines=overlap_lines,
        )
    return chunks


def _chunk_js_ts_file(
    *,
    repo_id: str,
    file_path: str,
    content: str,
    window_lines: int,
    overlap_lines: int,
) -> list[CodeChunk]:
    lines = content.splitlines(keepends=True)
    if not lines:
        return []

    boundaries: list[tuple[int, str, ChunkKind]] = []
    for idx, raw_line in enumerate(lines, start=1):
        # Only split on top-level (unindented) declarations.
        if not raw_line or raw_line[0].isspace():
            continue
        match = _JS_TS_DECL_RE.match(raw_line)
        if not match:
            continue
        if match.group(1):
            boundaries.append((idx, match.group(2), "function"))
        elif match.group(3):
            boundaries.append((idx, match.group(4), "class"))
        elif match.group(5):
            boundaries.append((idx, match.group(6), "class"))
        elif match.group(7):
            boundaries.append((idx, match.group(7), "function"))

    if not boundaries:
        return _window_chunks(
            repo_id=repo_id,
            file_path=file_path,
            lines=lines,
            window_lines=window_lines,
            overlap_lines=overlap_lines,
        )

    chunks: list[CodeChunk] = []
    first_decl_line = boundaries[0][0]
    if first_decl_line > 1:
        header = "".join(lines[: first_decl_line - 1])
        if header.strip():
            chunks.append(
                _make_chunk(
                    repo_id=repo_id,
                    file_path=file_path,
                    symbol_name="<module>",
                    chunk_kind="module",
                    start_line=1,
                    end_line=first_decl_line - 1,
                    content=header,
                )
            )

    for pos, (start_line, symbol_name, kind) in enumerate(boundaries):
        end_line = boundaries[pos + 1][0] - 1 if pos + 1 < len(boundaries) else len(lines)
        snippet = "".join(lines[start_line - 1 : end_line])
        if snippet.strip():
            chunks.append(
                _make_chunk(
                    repo_id=repo_id,
                    file_path=file_path,
                    symbol_name=symbol_name,
                    chunk_kind=kind,
                    start_line=start_line,
                    end_line=end_line,
                    content=snippet,
                )
            )
    return chunks or _window_chunks(
        repo_id=repo_id,
        file_path=file_path,
        lines=lines,
        window_lines=window_lines,
        overlap_lines=overlap_lines,
    )


def chunk_file(
    repo_id: str,
    file_path: str,
    content: str,
    *,
    window_lines: int = 80,
    overlap_lines: int = 15,
    max_class_lines: int = 120,
) -> list[CodeChunk]:
    if not content.strip():
        return []
    if file_path.endswith(".py"):
        return _chunk_python_file(
            repo_id=repo_id,
            file_path=file_path,
            content=content,
            window_lines=window_lines,
            overlap_lines=overlap_lines,
            max_class_lines=max_class_lines,
        )
    if file_path.lower().endswith(_JS_TS_SUFFIXES):
        return _chunk_js_ts_file(
            repo_id=repo_id,
            file_path=file_path,
            content=content,
            window_lines=window_lines,
            overlap_lines=overlap_lines,
        )
    return _window_chunks(
        repo_id=repo_id,
        file_path=file_path,
        lines=content.splitlines(keepends=True),
        window_lines=window_lines,
        overlap_lines=overlap_lines,
    )


def chunk_workspace(repo_id: str, workspace_files: Mapping[str, str]) -> list[CodeChunk]:
    chunks: list[CodeChunk] = []
    for path in sorted(workspace_files):
        parts = PurePosixPath(path.replace("\\", "/")).parts[:-1]
        if any(part in _EXCLUDED_CHUNK_DIRS for part in parts):
            continue
        chunks.extend(chunk_file(repo_id, path, workspace_files[path]))
    return chunks
