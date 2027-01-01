from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path

from agent.schemas import TriageResult
from retrieval.bm25 import bm25_rank, tokenize_code
from retrieval.chunker import chunk_workspace
from retrieval.embeddings import EmbeddingProvider
from retrieval.hybrid import (
    HybridCodeRetriever,
    promote_chunks_to_files,
    reciprocal_rank_fusion,
)
from retrieval.schemas import CodeChunk
from retrieval.store import RetrievalStore


class FakeEmbedder(EmbeddingProvider):
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.doc_calls: list[list[str]] = []

    @property
    def model_name(self) -> str:
        return "fake-emb"

    @property
    def dimensions(self) -> int:
        return 768

    def embed_documents(
        self, texts: Sequence[str], *, deadline: float | None = None
    ) -> list[list[float]]:
        del deadline
        if self.fail:
            raise RuntimeError("embedding down")
        self.doc_calls.append(list(texts))
        return [[1.0] + [0.0] * 767 for _ in texts]

    def embed_query(self, text: str, *, deadline: float | None = None) -> list[float]:
        del text, deadline
        if self.fail:
            raise RuntimeError("embedding down")
        return [1.0] + [0.0] * 767


class FakeStore(RetrievalStore):
    def __init__(self, *, fail: bool = False, rules_first: bool = True) -> None:
        self.fail = fail
        self.rules_first = rules_first
        self.rows: dict[tuple[str, str, int, int], CodeChunk] = {}

    def ensure_schema(self) -> None:
        if self.fail:
            raise ConnectionError("db offline")

    def upsert_chunks(
        self,
        repo_id: str,
        chunks: Sequence[CodeChunk],
        embed_fn: Callable[[Sequence[str]], list[list[float]]],
        *,
        embedding_model: str,
        embedding_dim: int,
    ) -> tuple[int, int, int]:
        del embedding_model, embedding_dim
        if self.fail:
            raise ConnectionError("db offline")
        new_chunks = [
            c
            for c in chunks
            if (repo_id, c.file_path, c.start_line, c.end_line) not in self.rows
            or self.rows[(repo_id, c.file_path, c.start_line, c.end_line)].content_hash
            != c.content_hash
        ]
        if new_chunks:
            embed_fn([c.content for c in new_chunks])
        for c in new_chunks:
            self.rows[(repo_id, c.file_path, c.start_line, c.end_line)] = c
        return len(new_chunks), len(chunks) - len(new_chunks), 0

    def search_vector(
        self,
        repo_id: str,
        query_vector: Sequence[float],
        *,
        embedding_model: str,
        embedding_dim: int,
        limit: int,
    ) -> list[tuple[CodeChunk, float]]:
        del query_vector, embedding_model, embedding_dim
        chunks = [c for (rid, _, _, _), c in self.rows.items() if rid == repo_id]
        if self.rules_first:
            chunks.sort(key=lambda c: (0 if "rules.py" in c.file_path else 1, c.file_path))
        return [(c, 0.9 if "rules.py" in c.file_path else 0.1) for c in chunks[:limit]]

    def search_lexical(
        self,
        repo_id: str,
        query_text: str,
        *,
        limit: int,
    ) -> list[tuple[CodeChunk, float]]:
        del query_text
        chunks = [c for (rid, _, _, _), c in self.rows.items() if rid == repo_id]
        chunks.sort(key=lambda c: (0 if "rules.py" in c.file_path else 1, c.file_path))
        return [(c, 1.0 if "rules.py" in c.file_path else 0.2) for c in chunks[:limit]]

    def delete_repo(self, repo_id: str) -> int:
        keys = [k for k in self.rows if k[0] == repo_id]
        for k in keys:
            del self.rows[k]
        return len(keys)


def _sample_bug_02_files() -> dict[str, str]:
    root = Path(__file__).resolve().parents[3] / "evals/dataset/sample_bug_02"
    return {
        p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
        for p in sorted(root.rglob("*.py"))
    }


def _sample_bug_02_triage() -> TriageResult:
    return TriageResult(
        exception_type="AssertionError",
        error_message_snippet="assert 6480 == 5832",
        failing_test_id="tests/test_orders.py::test_gold_customer_at_exact_threshold",
        suspected_files=["api/orders.py"],
        summary="Gold customer at exact 100,000 cent spend threshold did not receive Gold rebate.",
    )


def test_code_tokenizer_splits_snake_and_camel_case() -> None:
    tokens = tokenize_code("services/orderPricing.py::computeMemberRebate_cents")
    assert tokens == [
        "services",
        "order",
        "pricing",
        "py",
        "compute",
        "member",
        "rebate",
        "cents",
    ]


def test_bm25_finds_indirect_rules_module_on_sample_bug_02() -> None:
    files = _sample_bug_02_files()
    chunks = chunk_workspace("sample_bug_02", files)
    ranked = bm25_rank(
        [c.search_text for c in chunks],
        "gold customer threshold rebate annual spend",
    )
    assert ranked
    top_file = chunks[ranked[0][0]].file_path
    assert top_file == "domain/rules.py"


def test_rrf_fuses_dual_rankings_deterministically() -> None:
    chunks = chunk_workspace("r", {"a.py": "def a(): return 1\n", "b.py": "def b(): return 2\n"})
    triage = TriageResult(
        exception_type="AssertionError",
        error_message_snippet="x",
        failing_test_id="tests/test_x.py::test_x",
        suspected_files=[],
        summary="summary",
    )
    ranked = reciprocal_rank_fusion(
        vector_chunks=[chunks[1], chunks[0]],
        lexical_chunks=[chunks[1]],
        triage=triage,
        rrf_k=60,
    )
    assert ranked[0].chunk.file_path == "b.py"
    assert ranked[0].vector_rank == 1
    assert ranked[0].lexical_rank == 1


def test_promote_chunks_enforces_max_total_chars_but_keeps_top_1() -> None:
    files = {
        "big.py": "x" * 1000,
        "second.py": "y" * 600,
        "third.py": "z" * 100,
    }
    triage = _sample_bug_02_triage()
    chunks = [
        chunk_workspace("r", {"big.py": files["big.py"]})[0],
        chunk_workspace("r", {"second.py": files["second.py"]})[0],
        chunk_workspace("r", {"third.py": files["third.py"]})[0],
    ]
    ranked = reciprocal_rank_fusion(vector_chunks=chunks, lexical_chunks=[], triage=triage)
    promoted = promote_chunks_to_files(ranked, files, top_k_files=5, max_total_chars=500)
    assert [f.path for f in promoted] == ["big.py"]

    promoted2 = promote_chunks_to_files(ranked, files, top_k_files=5, max_total_chars=1200)
    assert [f.path for f in promoted2] == ["big.py"]


def test_hybrid_retriever_skips_unchanged_and_degrades_gracefully() -> None:
    files = _sample_bug_02_files()
    triage = _sample_bug_02_triage()
    store = FakeStore()
    embedder = FakeEmbedder()
    retriever = HybridCodeRetriever(
        store=store, embedding_provider=embedder, mode="pgvector", top_k_files=4
    )

    res1, diag1 = retriever.retrieve("sample_bug_02", files, "assert 6480 == 5832", triage)
    assert diag1.mode == "hybrid_pgvector"
    assert diag1.backend == "pgvector_hybrid"
    assert diag1.duration_ms >= 0.0
    assert diag1.indexed_chunks > 0
    assert diag1.skipped_unchanged == 0
    assert any(f.path == "domain/rules.py" for f in res1)

    _, diag2 = retriever.retrieve("sample_bug_02", files, "assert 6480 == 5832", triage)
    assert diag2.mode == "hybrid_pgvector"
    assert diag2.indexed_chunks == 0
    assert diag2.skipped_unchanged == diag1.indexed_chunks

    broken = HybridCodeRetriever(
        store=FakeStore(fail=True), embedding_provider=embedder, mode="pgvector"
    )
    res_fb, diag_fb = broken.retrieve("sample_bug_02", files, "Gold threshold rebate", triage)
    assert diag_fb.mode == "bm25_fallback"
    assert diag_fb.backend == "local_ast_bm25"
    assert diag_fb.degraded_reason is not None
    assert any(f.path == "domain/rules.py" for f in res_fb)


def test_auto_retrieval_mode_uses_local_first_below_threshold() -> None:
    files = _sample_bug_02_files()
    triage = _sample_bug_02_triage()
    store = FakeStore()
    embedder = FakeEmbedder()

    auto_retriever = HybridCodeRetriever(
        store=store,
        embedding_provider=embedder,
        mode="auto",
        pgvector_min_files=250,
        top_k_files=4,
    )
    res, diag = auto_retriever.retrieve("sample_bug_02", files, "assert 6480 == 5832", triage)
    assert diag.mode == "bm25_fallback"
    assert diag.backend == "local_ast_bm25"
    assert diag.duration_ms >= 0.0
    assert embedder.doc_calls == []
    assert store.rows == {}
    assert any(f.path == "domain/rules.py" for f in res)

    local_retriever = HybridCodeRetriever(
        store=store,
        embedding_provider=embedder,
        mode="local",
        pgvector_min_files=1,
        top_k_files=4,
    )
    _res_l, diag_l = local_retriever.retrieve(
        "sample_bug_02", files, "assert 6480 == 5832", triage
    )
    assert diag_l.backend == "local_ast_bm25"
    assert embedder.doc_calls == []
