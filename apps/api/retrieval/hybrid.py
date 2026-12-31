from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from pathlib import PurePosixPath
from typing import Protocol

from agent.schemas import RetrievedFile, TriageResult
from resilience import BudgetExceededError
from retrieval.bm25 import bm25_rank, tokenize_code
from retrieval.chunker import chunk_workspace
from retrieval.embeddings import EmbeddingProvider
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
    posix = PurePosixPath(rel_path)
    parts = [p.lower() for p in posix.parts]
    name = posix.name.lower()
    if any(part in ("test", "tests") for part in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"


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
    if not _is_test_file(chunk.file_path) and chunk.file_path.endswith(".py"):
        boost += 0.002
    return boost


def reciprocal_rank_fusion(
    *,
    vector_chunks: Sequence[CodeChunk],
    lexical_chunks: Sequence[CodeChunk],
    triage: TriageResult,
    rrf_k: int = 60,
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
        ranked.append(
            RankedChunk(
                chunk=chunk,
                rrf_score=rrf + boost,
                vector_rank=v_rank,
                lexical_rank=l_rank,
                path_boost=boost,
            )
        )

    ranked.sort(
        key=lambda item: (-item.rrf_score, item.chunk.file_path, item.chunk.start_line)
    )
    return ranked


def promote_chunks_to_files(
    ranked_chunks: Sequence[RankedChunk],
    workspace_files: Mapping[str, str],
    *,
    top_k_files: int = 5,
    max_total_chars: int = 24_000,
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
        content = workspace_files[path]
        if selected and total_chars + len(content) > max_total_chars:
            break
        selected.append(
            RetrievedFile(
                path=path,
                content=content,
                score=round(score, 6),
                matched_symbols=file_symbols[path][:4],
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


class HybridCodeRetriever:
    def __init__(
        self,
        *,
        store: RetrievalStore | None = None,
        embedding_provider: EmbeddingProvider | None = None,
        top_k_chunks: int = 12,
        top_k_files: int = 5,
        rrf_k: int = 60,
        max_total_chars: int = 24_000,
    ) -> None:
        self._store = store
        self._embedding_provider = embedding_provider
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
    ) -> tuple[list[RetrievedFile], RetrievalDiagnostics]:
        query = _build_query_text(raw_trace, triage)
        bm25_hits = bm25_rank([c.search_text for c in chunks], query)
        lexical_chunks = [chunks[idx] for idx, _ in bm25_hits[: self._top_k_chunks]]

        # Ensure suspected/module files still enter RRF even if BM25 terms miss completely.
        seen = {_chunk_key(c) for c in lexical_chunks}
        for chunk in chunks:
            if _chunk_key(chunk) in seen:
                continue
            if _compute_path_boost(chunk, triage) >= 0.01:
                lexical_chunks.append(chunk)
                seen.add(_chunk_key(chunk))

        ranked = reciprocal_rank_fusion(
            vector_chunks=[],
            lexical_chunks=lexical_chunks,
            triage=triage,
            rrf_k=self._rrf_k,
        )
        files = promote_chunks_to_files(
            ranked,
            workspace_files,
            top_k_files=self._top_k_files,
            max_total_chars=self._max_total_chars,
        )
        return (
            files,
            RetrievalDiagnostics(mode="bm25_fallback", degraded_reason=degraded_reason),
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
        chunks = chunk_workspace(repo_id, workspace_files)
        if not chunks:
            return [], RetrievalDiagnostics(mode="bm25_fallback")

        if self._store is None or self._embedding_provider is None:
            return self._bm25_fallback(chunks, workspace_files, raw_trace, triage)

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
            ranked = reciprocal_rank_fusion(
                vector_chunks=vector_chunks,
                lexical_chunks=lexical_chunks,
                triage=triage,
                rrf_k=self._rrf_k,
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
                    mode="hybrid_pgvector",
                    indexed_chunks=indexed,
                    skipped_unchanged=skipped,
                    pruned_chunks=pruned,
                ),
            )
        except BudgetExceededError:
            raise
        except Exception as exc:
            logger.warning("Hybrid retrieval unavailable (%s); falling back to BM25", exc)
            return self._bm25_fallback(
                chunks,
                workspace_files,
                raw_trace,
                triage,
                degraded_reason=f"{type(exc).__name__}: {exc}",
            )
