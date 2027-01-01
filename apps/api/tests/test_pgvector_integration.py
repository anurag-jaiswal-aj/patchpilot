from __future__ import annotations

from collections.abc import Sequence
from uuid import uuid4

import pytest

from config import Settings
from retrieval.chunker import chunk_workspace
from retrieval.store import PgVectorRetrievalStore


def _basis_vector(index: int, dim: int = 768) -> list[float]:
    vec = [0.0] * dim
    vec[index % dim] = 1.0
    return vec


@pytest.mark.pgvector
def test_pgvector_store_upsert_skip_prune_and_code_aware_fts() -> None:
    settings = Settings()
    assert settings.database_url is not None, "DATABASE_URL must be configured in .env"
    store = PgVectorRetrievalStore(
        settings.database_url.get_secret_value(),
        migration_url=(
            settings.database_url_unpooled.get_secret_value()
            if settings.database_url_unpooled
            else None
        ),
        embedding_dim=settings.embedding_dimensions,
    )
    store.ensure_schema()

    repo_id = f"test-{uuid4().hex}"
    files = {
        "domain/rules.py": (
            "def is_gold_member(annual_spend_cents: int) -> bool:\n"
            "    return annual_spend_cents >= 100_000\n"
        ),
        "services/tax.py": (
            "def computeTaxCents(net_subtotal_cents: int, rate_bps: int) -> int:\n"
            "    return (net_subtotal_cents * rate_bps) // 10_000\n"
        ),
    }

    embed_calls: list[int] = []

    def fake_embed(texts: Sequence[str]) -> list[list[float]]:
        embed_calls.append(len(texts))
        return [
            _basis_vector(0 if "is_gold_member" in t else 1, settings.embedding_dimensions)
            for t in texts
        ]

    try:
        chunks = chunk_workspace(repo_id, files)
        indexed, skipped, pruned = store.upsert_chunks(
            repo_id,
            chunks,
            fake_embed,
            embedding_model="test-model",
            embedding_dim=settings.embedding_dimensions,
        )
        assert indexed == len(chunks)
        assert skipped == 0
        assert pruned == 0
        assert len(embed_calls) == 1

        # Second identical upsert must skip all unchanged chunks (0 embed calls).
        indexed2, skipped2, pruned2 = store.upsert_chunks(
            repo_id,
            chunks,
            fake_embed,
            embedding_model="test-model",
            embedding_dim=settings.embedding_dimensions,
        )
        assert indexed2 == 0
        assert skipped2 == len(chunks)
        assert pruned2 == 0
        assert len(embed_calls) == 1

        # Vector query matches rules.py chunk and respects model/dim isolation.
        vec_hits = store.search_vector(
            repo_id,
            _basis_vector(0, settings.embedding_dimensions),
            embedding_model="test-model",
            embedding_dim=settings.embedding_dimensions,
            limit=5,
        )
        assert vec_hits
        assert vec_hits[0][0].file_path == "domain/rules.py"
        assert (
            store.search_vector(
                repo_id,
                _basis_vector(0, settings.embedding_dimensions),
                embedding_model="other-model",
                embedding_dim=settings.embedding_dimensions,
                limit=5,
            )
            == []
        )

        # Code-aware 'simple' FTS splits camelCase and snake_case identifiers.
        lex_camel = store.search_lexical(repo_id, "computeTaxCents", limit=5)
        assert lex_camel
        assert lex_camel[0][0].file_path == "services/tax.py"

        lex_snake = store.search_lexical(repo_id, "annual spend", limit=5)
        assert lex_snake
        assert lex_snake[0][0].file_path == "domain/rules.py"

        # Prune deleted file chunks on re-index.
        remaining_chunks = chunk_workspace(repo_id, {"domain/rules.py": files["domain/rules.py"]})
        indexed3, skipped3, pruned3 = store.upsert_chunks(
            repo_id,
            remaining_chunks,
            fake_embed,
            embedding_model="test-model",
            embedding_dim=settings.embedding_dimensions,
        )
        assert indexed3 == 0
        assert skipped3 == len(remaining_chunks)
        assert pruned3 == len(chunks) - len(remaining_chunks)
    finally:
        store.delete_repo(repo_id)
