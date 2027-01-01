from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from typing import Any

import psycopg
from pgvector.psycopg import register_vector

from retrieval.bm25 import tokenize_code
from retrieval.schemas import CodeChunk, validate_embedding_dim

ChunkKey = tuple[str, int, int]


class RetrievalStore(ABC):
    @abstractmethod
    def ensure_schema(self) -> None: ...

    @abstractmethod
    def upsert_chunks(
        self,
        repo_id: str,
        chunks: Sequence[CodeChunk],
        embed_fn: Callable[[Sequence[str]], list[list[float]]],
        *,
        embedding_model: str,
        embedding_dim: int,
    ) -> tuple[int, int, int]:
        """Upsert chunks incrementally and return `(indexed, skipped_unchanged, pruned)`."""

    @abstractmethod
    def search_vector(
        self,
        repo_id: str,
        query_vector: Sequence[float],
        *,
        embedding_model: str,
        embedding_dim: int,
        limit: int,
    ) -> list[tuple[CodeChunk, float]]: ...

    @abstractmethod
    def search_lexical(
        self,
        repo_id: str,
        query_text: str,
        *,
        limit: int,
    ) -> list[tuple[CodeChunk, float]]: ...

    @abstractmethod
    def delete_repo(self, repo_id: str) -> int: ...


class PgVectorRetrievalStore(RetrievalStore):
    def __init__(
        self,
        database_url: str,
        *,
        migration_url: str | None = None,
        embedding_dim: int = 768,
    ) -> None:
        self._database_url = database_url
        self._migration_url = migration_url or database_url
        self._embedding_dim = validate_embedding_dim(embedding_dim)

    def _connect(
        self,
        *,
        register_pgvector: bool = True,
        direct: bool = False,
    ) -> psycopg.Connection[Any]:
        target_url = self._migration_url if direct else self._database_url
        # prepare_threshold=None ensures compatibility with Neon PgBouncer transaction pooling.
        conn = psycopg.connect(target_url, autocommit=False, prepare_threshold=None)
        if register_pgvector:
            register_vector(conn)
        return conn

    def ensure_schema(self) -> None:
        dim = validate_embedding_dim(self._embedding_dim)
        with self._connect(register_pgvector=False, direct=True) as conn:
            with conn.cursor() as cur:
                cur.execute("CREATE EXTENSION IF NOT EXISTS vector")
                cur.execute(
                    f"""
                    CREATE TABLE IF NOT EXISTS code_chunks (
                        id BIGSERIAL PRIMARY KEY,
                        repo_id TEXT NOT NULL,
                        file_path TEXT NOT NULL,
                        symbol_name TEXT NOT NULL,
                        chunk_kind TEXT NOT NULL,
                        start_line INTEGER NOT NULL,
                        end_line INTEGER NOT NULL,
                        content TEXT NOT NULL,
                        content_hash TEXT NOT NULL,
                        search_text TEXT NOT NULL,
                        embedding_model TEXT NOT NULL,
                        embedding_dim INTEGER NOT NULL,
                        embedding vector({dim}) NOT NULL,
                        tsv tsvector GENERATED ALWAYS AS (
                            to_tsvector('simple', search_text)
                        ) STORED,
                        UNIQUE (repo_id, file_path, start_line, end_line)
                    )
                    """
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS code_chunks_tsv_idx ON code_chunks USING GIN (tsv)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS code_chunks_repo_idx "
                    "ON code_chunks (repo_id, embedding_model, embedding_dim)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS code_chunks_embedding_hnsw_idx "
                    "ON code_chunks USING hnsw (embedding vector_cosine_ops)"
                )
            conn.commit()

    def upsert_chunks(
        self,
        repo_id: str,
        chunks: Sequence[CodeChunk],
        embed_fn: Callable[[Sequence[str]], list[list[float]]],
        *,
        embedding_model: str,
        embedding_dim: int,
    ) -> tuple[int, int, int]:
        dim = validate_embedding_dim(embedding_dim)
        if dim != self._embedding_dim:
            raise ValueError(
                f"Embedding dim mismatch: store configured for {self._embedding_dim}, got {dim}"
            )

        incoming_keys: set[ChunkKey] = {
            (c.file_path, c.start_line, c.end_line) for c in chunks
        }
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT file_path, start_line, end_line, content_hash,
                           embedding_model, embedding_dim
                    FROM code_chunks
                    WHERE repo_id = %s
                    """,
                    (repo_id,),
                )
                existing: dict[ChunkKey, tuple[str, str, int]] = {
                    (str(r[0]), int(r[1]), int(r[2])): (str(r[3]), str(r[4]), int(r[5]))
                    for r in cur.fetchall()
                }

            to_embed: list[CodeChunk] = []
            skipped = 0
            for chunk in chunks:
                key: ChunkKey = (chunk.file_path, chunk.start_line, chunk.end_line)
                prev = existing.get(key)
                if prev == (chunk.content_hash, embedding_model, dim):
                    skipped += 1
                else:
                    to_embed.append(chunk)

            vectors: list[list[float]] = []
            if to_embed:
                vectors = embed_fn([self._format_doc_for_embedding(c) for c in to_embed])
                if len(vectors) != len(to_embed):
                    raise ValueError(
                        f"embed_fn returned {len(vectors)} vectors for {len(to_embed)} chunks"
                    )

            stale_keys = [k for k in existing if k not in incoming_keys]
            with conn.cursor() as cur:
                for chunk, vec in zip(to_embed, vectors, strict=True):
                    cur.execute(
                        """
                        INSERT INTO code_chunks (
                            repo_id, file_path, symbol_name, chunk_kind,
                            start_line, end_line, content, content_hash,
                            search_text, embedding_model, embedding_dim, embedding
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::vector)
                        ON CONFLICT (repo_id, file_path, start_line, end_line)
                        DO UPDATE SET
                            symbol_name = EXCLUDED.symbol_name,
                            chunk_kind = EXCLUDED.chunk_kind,
                            content = EXCLUDED.content,
                            content_hash = EXCLUDED.content_hash,
                            search_text = EXCLUDED.search_text,
                            embedding_model = EXCLUDED.embedding_model,
                            embedding_dim = EXCLUDED.embedding_dim,
                            embedding = EXCLUDED.embedding
                        """,
                        (
                            repo_id,
                            chunk.file_path,
                            chunk.symbol_name,
                            chunk.chunk_kind,
                            chunk.start_line,
                            chunk.end_line,
                            chunk.content,
                            chunk.content_hash,
                            chunk.search_text,
                            embedding_model,
                            dim,
                            vec,
                        ),
                    )
                for file_path, start_line, end_line in stale_keys:
                    cur.execute(
                        """
                        DELETE FROM code_chunks
                        WHERE repo_id = %s
                          AND file_path = %s
                          AND start_line = %s
                          AND end_line = %s
                        """,
                        (repo_id, file_path, start_line, end_line),
                    )
            conn.commit()
            return len(to_embed), skipped, len(stale_keys)

    @staticmethod
    def _format_doc_for_embedding(chunk: CodeChunk) -> str:
        return (
            f"file: {chunk.file_path}\n"
            f"symbol: {chunk.symbol_name}\n"
            f"lines: {chunk.start_line}-{chunk.end_line}\n"
            f"{chunk.content}"
        )

    def search_vector(
        self,
        repo_id: str,
        query_vector: Sequence[float],
        *,
        embedding_model: str,
        embedding_dim: int,
        limit: int,
    ) -> list[tuple[CodeChunk, float]]:
        dim = validate_embedding_dim(embedding_dim)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                    SELECT repo_id, file_path, symbol_name, chunk_kind,
                           start_line, end_line, content, content_hash, search_text,
                           1.0 - (embedding <=> %s::vector) AS similarity
                    FROM code_chunks
                    WHERE repo_id = %s
                      AND embedding_model = %s
                      AND embedding_dim = %s
                    ORDER BY embedding <=> %s::vector ASC, file_path ASC, start_line ASC
                    LIMIT %s
                    """,
                (list(query_vector), repo_id, embedding_model, dim, list(query_vector), limit),
            )
            rows = cur.fetchall()
        return [
            (
                CodeChunk(
                    repo_id=str(r[0]),
                    file_path=str(r[1]),
                    symbol_name=str(r[2]),
                    chunk_kind=r[3],
                    start_line=int(r[4]),
                    end_line=int(r[5]),
                    content=str(r[6]),
                    content_hash=str(r[7]),
                    search_text=str(r[8]),
                ),
                float(r[9]),
            )
            for r in rows
        ]

    def search_lexical(
        self,
        repo_id: str,
        query_text: str,
        *,
        limit: int,
    ) -> list[tuple[CodeChunk, float]]:
        tokenized = " ".join(tokenize_code(query_text))
        if not tokenized:
            return []
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                    SELECT repo_id, file_path, symbol_name, chunk_kind,
                           start_line, end_line, content, content_hash, search_text,
                           ts_rank_cd(tsv, plainto_tsquery('simple', %s)) AS rank
                    FROM code_chunks
                    WHERE repo_id = %s
                      AND tsv @@ plainto_tsquery('simple', %s)
                    ORDER BY rank DESC, file_path ASC, start_line ASC
                    LIMIT %s
                    """,
                (tokenized, repo_id, tokenized, limit),
            )
            rows = cur.fetchall()
        return [
            (
                CodeChunk(
                    repo_id=str(r[0]),
                    file_path=str(r[1]),
                    symbol_name=str(r[2]),
                    chunk_kind=r[3],
                    start_line=int(r[4]),
                    end_line=int(r[5]),
                    content=str(r[6]),
                    content_hash=str(r[7]),
                    search_text=str(r[8]),
                ),
                float(r[9]),
            )
            for r in rows
        ]

    def delete_repo(self, repo_id: str) -> int:
        with self._connect(register_pgvector=False) as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM code_chunks WHERE repo_id = %s", (repo_id,))
                deleted = cur.rowcount
            conn.commit()
            return int(deleted or 0)
