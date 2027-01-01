from __future__ import annotations

from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "ALLOWED_EMBEDDING_DIMS": ("retrieval.schemas", "ALLOWED_EMBEDDING_DIMS"),
    "CodeChunk": ("retrieval.schemas", "CodeChunk"),
    "CodeRetriever": ("retrieval.hybrid", "CodeRetriever"),
    "EmbeddingError": ("retrieval.embeddings", "EmbeddingError"),
    "EmbeddingProvider": ("retrieval.embeddings", "EmbeddingProvider"),
    "GeminiEmbeddingProvider": ("retrieval.embeddings", "GeminiEmbeddingProvider"),
    "HybridCodeRetriever": ("retrieval.hybrid", "HybridCodeRetriever"),
    "PgVectorRetrievalStore": ("retrieval.store", "PgVectorRetrievalStore"),
    "RankedChunk": ("retrieval.schemas", "RankedChunk"),
    "RetrievalDiagnostics": ("retrieval.schemas", "RetrievalDiagnostics"),
    "RetrievalStore": ("retrieval.store", "RetrievalStore"),
    "bm25_rank": ("retrieval.bm25", "bm25_rank"),
    "build_search_text": ("retrieval.bm25", "build_search_text"),
    "chunk_file": ("retrieval.chunker", "chunk_file"),
    "chunk_workspace": ("retrieval.chunker", "chunk_workspace"),
    "extract_traceback_locations": ("retrieval.import_graph", "extract_traceback_locations"),
    "l2_normalize": ("retrieval.embeddings", "l2_normalize"),
    "promote_chunks_to_files": ("retrieval.hybrid", "promote_chunks_to_files"),
    "reciprocal_rank_fusion": ("retrieval.hybrid", "reciprocal_rank_fusion"),
    "resolve_local_imports": ("retrieval.import_graph", "resolve_local_imports"),
    "tokenize_code": ("retrieval.bm25", "tokenize_code"),
    "validate_embedding_dim": ("retrieval.schemas", "validate_embedding_dim"),
}

__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    module = __import__(module_name, fromlist=[attr_name])
    return getattr(module, attr_name)
