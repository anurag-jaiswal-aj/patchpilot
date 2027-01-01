from __future__ import annotations

import logging
import time
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath
from typing import Literal, Protocol

from agent.languages import SOURCE_EXTENSIONS, detect_language, is_any_test_path
from agent.policy import is_policy_file
from agent.schemas import RetrievedFile, TriageResult
from resilience import BudgetExceededError
from retrieval.bm25 import bm25_rank, tokenize_code
from retrieval.chunker import chunk_workspace
from retrieval.embeddings import EmbeddingProvider
from retrieval.import_graph import extract_traceback_locations, resolve_local_imports
from retrieval.schemas import CodeChunk, RankedChunk, RetrievalDiagnostics
from retrieval.store import ChunkKey, RetrievalStore

logger = logging.getLogger(__name__)

_STOP_TOKENS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "when",
        "where",
        "not",
        "failed",
        "error",
        "assert",
        "assertion",
        "assertionerror",
        "line",
        "file",
        "none",
        "true",
        "false",
        "test",
        "tests",
        "def",
        "return",
        "self",
    }
)


class CodeRetriever(Protocol):
    def retrieve(
        self,
        repo_id: str,
        workspace_files: Mapping[str, str],
        raw_trace: str,
        triage: TriageResult,
        *,
        deadline: float | None = None,
    ) -> tuple[list[RetrievedFile], RetrievalDiagnostics]: ...


def _chunk_key(chunk: CodeChunk) -> ChunkKey:
    return (chunk.file_path, chunk.start_line, chunk.end_line)


def _is_test_file(rel_path: str) -> bool:
    return is_any_test_path(rel_path)


def _compute_path_boost(chunk: CodeChunk, triage: TriageResult) -> float:
    lower_path = chunk.file_path.lower()
    suspected = {p.replace("\\", "/").lstrip("./").lower() for p in triage.suspected_files}
    test_module_hint = triage.failing_test_id.split("::")[0].replace("\\", "/").lower()
    boost = 0.0
    if lower_path in suspected:
        boost += 0.03
    elif any(s and lower_path.endswith(s) for s in suspected):
        boost += 0.015
    if lower_path == test_module_hint:
        boost += 0.01
    if not _is_test_file(chunk.file_path) and PurePosixPath(lower_path).suffix in SOURCE_EXTENSIONS:
        boost += 0.002
    return boost


def _collect_traceback_and_imports(
    *,
    raw_trace: str,
    workspace_files: Mapping[str, str] | None,
    triage: TriageResult,
    language: str | None = None,
) -> tuple[list[tuple[str, int]], set[str]]:
    if not workspace_files:
        return [], set()
    effective_lang = language or detect_language(workspace_files)
    tb_locs = (
        extract_traceback_locations(raw_trace, workspace_files, effective_lang)
        if raw_trace
        else []
    )
    if not tb_locs:
        return [], set()
    seed_files: list[str] = []
    for path, _line in tb_locs:
        if path not in seed_files:
            seed_files.append(path)

    import_targets: set[str] = set()
    seed_set = set(seed_files)
    for seed_path in seed_files:
        content = workspace_files.get(seed_path)
        if not content:
            continue
        for target in resolve_local_imports(seed_path, content, workspace_files, effective_lang):
            if target not in seed_set and not _is_test_file(target):
                import_targets.add(target)
    return tb_locs, import_targets


def _chunk_overlaps_traceback(chunk: CodeChunk, tb_locs: Sequence[tuple[str, int]]) -> bool:
    for path, line_no in tb_locs:
        if chunk.file_path == path and chunk.start_line <= line_no <= chunk.end_line:
            return True
    return False


def reciprocal_rank_fusion(
    *,
    vector_chunks: Sequence[CodeChunk],
    lexical_chunks: Sequence[CodeChunk],
    triage: TriageResult,
    rrf_k: int = 60,
    workspace_files: Mapping[str, str] | None = None,
    raw_trace: str = "",
    language: str | None = None,
) -> list[RankedChunk]:
    by_key: dict[ChunkKey, CodeChunk] = {}
    vector_ranks: dict[ChunkKey, int] = {}
    lexical_ranks: dict[ChunkKey, int] = {}

    for rank, chunk in enumerate(vector_chunks, start=1):
        key = _chunk_key(chunk)
        if key not in vector_ranks:
            vector_ranks[key] = rank
            by_key[key] = chunk

    for rank, chunk in enumerate(lexical_chunks, start=1):
        key = _chunk_key(chunk)
        if key not in lexical_ranks:
            lexical_ranks[key] = rank
            by_key.setdefault(key, chunk)

    tb_locs, import_targets = _collect_traceback_and_imports(
        raw_trace=raw_trace,
        workspace_files=workspace_files,
        triage=triage,
        language=language,
    )

    ranked: list[RankedChunk] = []
    for key, chunk in by_key.items():
        v_rank = vector_ranks.get(key)
        l_rank = lexical_ranks.get(key)
        rrf = 0.0
        if v_rank is not None:
            rrf += 1.0 / (rrf_k + v_rank)
        if l_rank is not None:
            rrf += 1.0 / (rrf_k + l_rank)
        boost = _compute_path_boost(chunk, triage)
        tb_pinned = _chunk_overlaps_traceback(chunk, tb_locs)
        imp_hop = (not tb_pinned) and (chunk.file_path in import_targets)
        if tb_pinned:
            boost += 0.20
        elif imp_hop:
            boost += 0.012
        ranked.append(
            RankedChunk(
                chunk=chunk,
                rrf_score=rrf + boost,
                vector_rank=v_rank,
                lexical_rank=l_rank,
                path_boost=boost,
                traceback_pinned=tb_pinned,
                import_hop=imp_hop,
            )
        )

    ranked.sort(
        key=lambda item: (
            not item.traceback_pinned,
            -item.rrf_score,
            item.chunk.file_path,
            item.chunk.start_line,
        )
    )
    return ranked


def _slice_file_window(
    content: str,
    matched_symbols: Sequence[str],
    *,
    max_file_chars: int = 8_000,
    context_lines: int = 50,
) -> str:
    """Keep full content for normal files; slice merged windows around matches for huge files."""
    if len(content) <= max_file_chars:
        return content

    lines = content.splitlines(keepends=True)
    total_lines = len(lines)
    if total_lines == 0:
        return content

    ranges: list[tuple[int, int]] = []
    for sym in matched_symbols:
        if ":" not in sym or "-" not in sym.rsplit(":", 1)[1]:
            continue
        span = sym.rsplit(":", 1)[1]
        start_s, end_s = span.split("-", 1)
        if start_s.isdigit() and end_s.isdigit():
            lo = max(1, int(start_s) - context_lines)
            hi = min(total_lines, int(end_s) + context_lines)
            ranges.append((lo, hi))

    if not ranges:
        cut = content[:max_file_chars]
        nl_pos = cut.rfind("\n")
        if nl_pos >= 200:
            cut = cut[: nl_pos + 1]
        return cut + "\n# ... [file truncated]\n"

    ranges.sort()
    merged: list[tuple[int, int]] = [ranges[0]]
    for lo, hi in ranges[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi + 5:
            merged[-1] = (prev_lo, max(prev_hi, hi))
        else:
            merged.append((lo, hi))

    parts: list[str] = []
    used = 0
    for lo, hi in merged:
        header = f"# --- lines {lo}-{hi} of {total_lines} ---\n"
        body = "".join(lines[lo - 1 : hi])
        block = header + body
        if used + len(block) > max_file_chars:
            remaining = max(0, max_file_chars - used - len(header) - 40)
            if remaining >= 200:
                cut = body[:remaining]
                nl_pos = cut.rfind("\n")
                if nl_pos >= 200:
                    cut = cut[: nl_pos + 1]
                parts.append(header + cut + "\n# ... [window truncated]\n")
            elif not parts:
                cut = body[:max_file_chars]
                nl_pos = cut.rfind("\n")
                if nl_pos >= 200:
                    cut = cut[: nl_pos + 1]
                parts.append(header + cut + "\n# ... [window truncated]\n")
            break
        parts.append(block)
        used += len(block)

    return "\n# ... [omitted lines] ...\n".join(parts)


def promote_chunks_to_files(
    ranked_chunks: Sequence[RankedChunk],
    workspace_files: Mapping[str, str],
    *,
    top_k_files: int = 5,
    max_total_chars: int = 24_000,
    max_file_chars: int = 8_000,
) -> list[RetrievedFile]:
    file_scores: dict[str, float] = {}
    file_symbols: dict[str, list[str]] = {}
    for item in ranked_chunks:
        path = item.chunk.file_path
        if path not in workspace_files:
            continue
        if path not in file_scores:
            file_scores[path] = item.rrf_score
            file_symbols[path] = []
        hint = f"{item.chunk.symbol_name}:{item.chunk.start_line}-{item.chunk.end_line}"
        if hint not in file_symbols[path]:
            file_symbols[path].append(hint)

    ordered = sorted(file_scores.items(), key=lambda entry: (-entry[1], entry[0]))
    selected: list[RetrievedFile] = []
    total_chars = 0
    for path, score in ordered:
        if len(selected) >= top_k_files:
            break
        raw_content = workspace_files[path]
        symbols = file_symbols[path][:6]
        content = _slice_file_window(
            raw_content,
            symbols,
            max_file_chars=max_file_chars,
        )
        if selected and total_chars + len(content) > max_total_chars:
            break
        selected.append(
            RetrievedFile(
                path=path,
                content=content,
                score=round(score, 6),
                matched_symbols=symbols[:4],
            )
        )
        total_chars += len(content)
    return selected


def _build_query_text(raw_trace: str, triage: TriageResult) -> str:
    return (
        f"{triage.summary}\n"
        f"{triage.exception_type}: {triage.error_message_snippet}\n"
        f"Test: {triage.failing_test_id}\n"
        f"Suspected: {' '.join(triage.suspected_files)}\n"
        f"{raw_trace[:1500]}"
    )


def _build_lexical_segments(raw_trace: str, triage: TriageResult) -> list[str]:
    segments: list[str] = []
    for candidate in (triage.summary, triage.failing_test_id, " ".join(triage.suspected_files)):
        if candidate.strip():
            segments.append(candidate)
    seen_terms: set[str] = set()
    for tok in tokenize_code(f"{triage.summary} {triage.error_message_snippet} {raw_trace[:1000]}"):
        if tok in _STOP_TOKENS or tok.isdigit() or len(tok) < 3 or tok in seen_terms:
            continue
        seen_terms.add(tok)
        segments.append(tok)
        if len(segments) >= 10:
            break
    return segments


_VENDOR_PREFIXES = (
    "node_modules/",
    ".venv/",
    "venv/",
    "__pycache__/",
    ".git/",
    "dist/",
    "build/",
    ".next/",
)


_SOURCE_EXT_TUPLE = tuple(SOURCE_EXTENSIONS)


def _count_non_test_source_files(workspace_files: Mapping[str, str]) -> int:
    count = 0
    for path in workspace_files:
        norm = path.replace("\\", "/").lstrip("./")
        if any(norm.startswith(p) or f"/{p}" in norm for p in _VENDOR_PREFIXES):
            continue
        if is_any_test_path(norm) or is_policy_file(norm):
            continue
        if norm.lower().endswith(_SOURCE_EXT_TUPLE):
            count += 1
    return count


class HybridCodeRetriever:
    def __init__(
        self,
        *,
        store: RetrievalStore | None = None,
        embedding_provider: EmbeddingProvider | None = None,
        mode: Literal["auto", "local", "pgvector"] = "auto",
        pgvector_min_files: int = 250,
        top_k_chunks: int = 12,
        top_k_files: int = 5,
        rrf_k: int = 60,
        max_total_chars: int = 24_000,
    ) -> None:
        self._store = store
        self._embedding_provider = embedding_provider
        self._mode = mode
        self._pgvector_min_files = pgvector_min_files
        self._top_k_chunks = top_k_chunks
        self._top_k_files = top_k_files
        self._rrf_k = rrf_k
        self._max_total_chars = max_total_chars

    def _lexical_search_pg(
        self,
        repo_id: str,
        raw_trace: str,
        triage: TriageResult,
    ) -> list[CodeChunk]:
        assert self._store is not None
        merged: dict[ChunkKey, tuple[CodeChunk, float]] = {}
        full_query = f"{triage.summary} {triage.error_message_snippet}"
        for chunk, score in self._store.search_lexical(
            repo_id, full_query, limit=self._top_k_chunks
        ):
            merged[_chunk_key(chunk)] = (chunk, score)

        if len(merged) < self._top_k_chunks:
            for segment in _build_lexical_segments(raw_trace, triage):
                for chunk, score in self._store.search_lexical(
                    repo_id, segment, limit=self._top_k_chunks
                ):
                    key = _chunk_key(chunk)
                    prev = merged.get(key)
                    if prev is None or score > prev[1]:
                        merged[key] = (chunk, score)

        ordered = sorted(
            merged.values(),
            key=lambda item: (-item[1], item[0].file_path, item[0].start_line),
        )
        return [chunk for chunk, _ in ordered[: self._top_k_chunks]]

    def _bm25_fallback(
        self,
        chunks: Sequence[CodeChunk],
        workspace_files: Mapping[str, str],
        raw_trace: str,
        triage: TriageResult,
        *,
        degraded_reason: str | None = None,
        duration_ms: float = 0.0,
    ) -> tuple[list[RetrievedFile], RetrievalDiagnostics]:
        query = _build_query_text(raw_trace, triage)
        bm25_hits = bm25_rank([c.search_text for c in chunks], query)
        lexical_chunks = [chunks[idx] for idx, _ in bm25_hits[: self._top_k_chunks]]

        # Ensure suspected, traceback-pinned, and 1-hop import chunks always enter RRF.
        tb_locs, import_targets = _collect_traceback_and_imports(
            raw_trace=raw_trace,
            workspace_files=workspace_files,
            triage=triage,
        )
        seen = {_chunk_key(c) for c in lexical_chunks}
        for chunk in chunks:
            if _chunk_key(chunk) in seen:
                continue
            if (
                _compute_path_boost(chunk, triage) >= 0.01
                or _chunk_overlaps_traceback(chunk, tb_locs)
                or chunk.file_path in import_targets
            ):
                lexical_chunks.append(chunk)
                seen.add(_chunk_key(chunk))

        ranked = reciprocal_rank_fusion(
            vector_chunks=[],
            lexical_chunks=lexical_chunks,
            triage=triage,
            rrf_k=self._rrf_k,
            workspace_files=workspace_files,
            raw_trace=raw_trace,
        )
        files = promote_chunks_to_files(
            ranked,
            workspace_files,
            top_k_files=self._top_k_files,
            max_total_chars=self._max_total_chars,
        )
        return (
            files,
            RetrievalDiagnostics(
                mode="bm25_fallback",
                backend="local_ast_bm25",
                duration_ms=duration_ms,
                degraded_reason=degraded_reason,
            ),
        )

    def retrieve(
        self,
        repo_id: str,
        workspace_files: Mapping[str, str],
        raw_trace: str,
        triage: TriageResult,
        *,
        deadline: float | None = None,
    ) -> tuple[list[RetrievedFile], RetrievalDiagnostics]:
        t0 = time.perf_counter()
        chunks = chunk_workspace(repo_id, workspace_files)
        if not chunks:
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            return [], RetrievalDiagnostics(
                mode="bm25_fallback", backend="local_ast_bm25", duration_ms=elapsed
            )

        use_local = (
            self._mode == "local"
            or self._store is None
            or self._embedding_provider is None
            or (
                self._mode == "auto"
                and _count_non_test_source_files(workspace_files) < self._pgvector_min_files
            )
        )
        if use_local:
            files, diag = self._bm25_fallback(chunks, workspace_files, raw_trace, triage)
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            return files, diag.model_copy(update={"duration_ms": elapsed})

        assert self._store is not None and self._embedding_provider is not None
        store = self._store
        embedder = self._embedding_provider
        try:
            store.ensure_schema()
            indexed, skipped, pruned = store.upsert_chunks(
                repo_id,
                chunks,
                lambda texts: embedder.embed_documents(texts, deadline=deadline),
                embedding_model=embedder.model_name,
                embedding_dim=embedder.dimensions,
            )
            query_vector = embedder.embed_query(
                _build_query_text(raw_trace, triage), deadline=deadline
            )
            vector_hits = store.search_vector(
                repo_id,
                query_vector,
                embedding_model=embedder.model_name,
                embedding_dim=embedder.dimensions,
                limit=self._top_k_chunks,
            )
            vector_chunks = [chunk for chunk, _ in vector_hits]
            lexical_chunks = self._lexical_search_pg(repo_id, raw_trace, triage)
            tb_locs, import_targets = _collect_traceback_and_imports(
                raw_trace=raw_trace,
                workspace_files=workspace_files,
                triage=triage,
            )
            seen_lex = {_chunk_key(c) for c in lexical_chunks}
            for chunk in chunks:
                if _chunk_key(chunk) in seen_lex:
                    continue
                if (
                    _chunk_overlaps_traceback(chunk, tb_locs)
                    or chunk.file_path in import_targets
                ):
                    lexical_chunks.append(chunk)
                    seen_lex.add(_chunk_key(chunk))
            ranked = reciprocal_rank_fusion(
                vector_chunks=vector_chunks,
                lexical_chunks=lexical_chunks,
                triage=triage,
                rrf_k=self._rrf_k,
                workspace_files=workspace_files,
                raw_trace=raw_trace,
            )
            files = promote_chunks_to_files(
                ranked,
                workspace_files,
                top_k_files=self._top_k_files,
                max_total_chars=self._max_total_chars,
            )
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            return (
                files,
                RetrievalDiagnostics(
                    mode="hybrid_pgvector",
                    backend="pgvector_hybrid",
                    duration_ms=elapsed,
                    indexed_chunks=indexed,
                    skipped_unchanged=skipped,
                    pruned_chunks=pruned,
                ),
            )
        except BudgetExceededError:
            raise
        except Exception as exc:
            logger.warning("Hybrid retrieval unavailable (%s); falling back to BM25", exc)
            files, diag = self._bm25_fallback(
                chunks,
                workspace_files,
                raw_trace,
                triage,
                degraded_reason=f"{type(exc).__name__}: {exc}",
            )
            elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
            return files, diag.model_copy(update={"duration_ms": elapsed})
