from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ChunkKind = Literal["function", "class", "module", "window"]
RetrievalMode = Literal["hybrid_pgvector", "bm25_fallback"]
RetrievalBackend = Literal["local_ast_bm25", "pgvector_hybrid"]

ALLOWED_EMBEDDING_DIMS = frozenset({768, 1536, 3072})


def validate_embedding_dim(dim: int) -> int:
    if dim not in ALLOWED_EMBEDDING_DIMS:
        allowed = ", ".join(str(d) for d in sorted(ALLOWED_EMBEDDING_DIMS))
        raise ValueError(f"Unsupported embedding dimension {dim}; expected one of: {allowed}")
    return dim


class CodeChunk(BaseModel):
    model_config = ConfigDict(frozen=True)

    repo_id: str
    file_path: str
    symbol_name: str
    chunk_kind: ChunkKind
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    content: str
    content_hash: str
    search_text: str


class RankedChunk(BaseModel):
    model_config = ConfigDict(frozen=True)

    chunk: CodeChunk
    rrf_score: float
    vector_rank: int | None = None
    lexical_rank: int | None = None
    path_boost: float = 0.0
    traceback_pinned: bool = False
    import_hop: bool = False


class RetrievalDiagnostics(BaseModel):
    model_config = ConfigDict(frozen=True)

    mode: RetrievalMode
    backend: RetrievalBackend = "local_ast_bm25"
    duration_ms: float = 0.0
    indexed_chunks: int = 0
    skipped_unchanged: int = 0
    pruned_chunks: int = 0
    degraded_reason: str | None = None
