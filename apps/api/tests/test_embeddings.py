from __future__ import annotations

import math
import random
from types import SimpleNamespace
from typing import Any

import pytest

from agent.router import BudgetExceededError
from config import Settings
from retrieval.embeddings import EmbeddingError, GeminiEmbeddingProvider, l2_normalize
from retrieval.schemas import validate_embedding_dim


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class FakeTransientError(Exception):
    def __init__(self, code: int) -> None:
        super().__init__(f"HTTP {code}")
        self.code = code
        self.status_code = code
        self.response = SimpleNamespace(status_code=code, headers={})


class FakeEmbedClient:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[dict[str, Any]] = []
        self.models = self

    def embed_content(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _embed_resp(count: int, dim: int = 768, fill: float = 2.0) -> Any:
    return SimpleNamespace(
        embeddings=[SimpleNamespace(values=[fill] * dim) for _ in range(count)]
    )


def test_validate_embedding_dim_allowlist() -> None:
    assert validate_embedding_dim(768) == 768
    assert validate_embedding_dim(1536) == 1536
    assert validate_embedding_dim(3072) == 3072
    with pytest.raises(ValueError, match="Unsupported embedding dimension"):
        validate_embedding_dim(512)


def test_l2_normalize_unit_length_and_zero_guard() -> None:
    normed = l2_normalize([3.0, 4.0])
    assert normed == pytest.approx([0.6, 0.8])
    assert math.sqrt(sum(x * x for x in normed)) == pytest.approx(1.0)
    with pytest.raises(ValueError, match="zero-length"):
        l2_normalize([0.0, 0.0, 0.0])


def test_gemini_embeddings_batches_normalizes_and_sets_task_types() -> None:
    clock = FakeClock()
    client = FakeEmbedClient([_embed_resp(2, 768), _embed_resp(1, 768), _embed_resp(1, 768)])
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        embedding_dimensions=768,
        embedding_batch_size=2,
        embedding_rpm=60.0,
        llm_per_call_timeout_seconds=30.0,
    )
    provider = GeminiEmbeddingProvider(settings, client=client, clock=clock, sleep=clock.sleep)

    docs = provider.embed_documents(["d1", "d2", "d3"], deadline=100.0)
    query = provider.embed_query("find gold threshold", deadline=100.0)

    assert len(docs) == 3
    assert len(query) == 768
    assert math.sqrt(sum(x * x for x in docs[0])) == pytest.approx(1.0)
    assert math.sqrt(sum(x * x for x in query)) == pytest.approx(1.0)

    assert client.calls[0]["contents"] == ["d1", "d2"]
    assert client.calls[0]["config"].task_type == "RETRIEVAL_DOCUMENT"
    assert client.calls[0]["config"].output_dimensionality == 768
    assert client.calls[1]["contents"] == ["d3"]
    assert client.calls[2]["config"].task_type == "CODE_RETRIEVAL_QUERY"
    assert client.calls[2]["config"].http_options.timeout == 30000


def test_gemini_embeddings_retries_503_and_clamps_timeout() -> None:
    clock = FakeClock(start=5.0)
    client = FakeEmbedClient([FakeTransientError(503), _embed_resp(1, 768)])
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        embedding_dimensions=768,
        embedding_rpm=60.0,
        llm_max_backoff_retries=2,
        llm_base_backoff_seconds=0.5,
        llm_per_call_timeout_seconds=30.0,
    )
    provider = GeminiEmbeddingProvider(
        settings,
        client=client,
        clock=clock,
        sleep=clock.sleep,
        rng=random.Random(0),
    )

    vec = provider.embed_query("q", deadline=18.0)
    assert len(vec) == 768
    assert len(clock.sleeps) == 1
    assert client.calls[0]["config"].http_options.timeout == 13000

    with pytest.raises(BudgetExceededError):
        provider.embed_query("q", deadline=clock.now)


def test_gemini_embeddings_rejects_mismatched_count() -> None:
    client = FakeEmbedClient([_embed_resp(1, 768)])
    provider = GeminiEmbeddingProvider(Settings(_env_file=None), client=client)  # type: ignore[call-arg]
    with pytest.raises(EmbeddingError, match="Expected 2 embeddings"):
        provider.embed_documents(["a", "b"])
