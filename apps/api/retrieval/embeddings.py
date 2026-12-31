from __future__ import annotations

import logging
import math
import random
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from typing import Any

from google import genai
from google.genai import types

from config import Settings
from resilience import (
    BudgetExceededError,
    TokenBucketRateLimiter,
    extract_retry_after,
    is_transient_error,
)
from retrieval.schemas import validate_embedding_dim

logger = logging.getLogger(__name__)


class EmbeddingError(RuntimeError):
    """Raised when embedding generation fails."""


def l2_normalize(vector: Sequence[float]) -> list[float]:
    norm = math.sqrt(sum(val * val for val in vector))
    if norm == 0.0:
        raise ValueError("Cannot L2-normalize a zero-length embedding vector")
    return [val / norm for val in vector]


class EmbeddingProvider(ABC):
    @property
    @abstractmethod
    def model_name(self) -> str: ...

    @property
    @abstractmethod
    def dimensions(self) -> int: ...

    @abstractmethod
    def embed_documents(
        self, texts: Sequence[str], *, deadline: float | None = None
    ) -> list[list[float]]: ...

    @abstractmethod
    def embed_query(self, text: str, *, deadline: float | None = None) -> list[float]: ...


class GeminiEmbeddingProvider(EmbeddingProvider):
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        client: Any | None = None,
        limiter: TokenBucketRateLimiter | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
    ) -> None:
        self._settings = settings or Settings()
        self._model = self._settings.embedding_model
        self._dimensions = validate_embedding_dim(self._settings.embedding_dimensions)
        self._batch_size = self._settings.embedding_batch_size
        self._client = client
        self._clock = clock
        self._sleep = sleep
        self._rng = rng or random.Random()
        self._limiter = limiter or TokenBucketRateLimiter(
            capacity=min(self._settings.embedding_rpm, 4.0),
            refill_per_second=self._settings.embedding_rpm / 60.0,
            clock=clock,
            sleep=sleep,
        )

    @property
    def model_name(self) -> str:
        return self._model

    @property
    def dimensions(self) -> int:
        return self._dimensions

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        secret = self._settings.gemini_api_key
        if secret is None or not secret.get_secret_value():
            raise EmbeddingError("GEMINI_API_KEY is required for Gemini embeddings")
        self._client = genai.Client(
            api_key=secret.get_secret_value(),
            http_options={"retry_options": {"attempts": 1}},
        )
        return self._client

    def _compute_call_timeout_ms(self, deadline: float | None) -> int:
        cap = self._settings.llm_per_call_timeout_seconds
        if deadline is None:
            return max(1000, int(cap * 1000))
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise BudgetExceededError("Wall-clock deadline reached before embedding request")
        return max(1000, int(min(remaining, cap) * 1000))

    def _compute_backoff(self, attempt: int, exc: BaseException) -> float:
        max_backoff = self._settings.llm_max_backoff_seconds
        base_backoff = self._settings.llm_base_backoff_seconds
        retry_after = extract_retry_after(exc)
        if retry_after is not None:
            return min(max_backoff, max(0.0, retry_after))
        capped = min(max_backoff, base_backoff * (2**attempt))
        jitter_cap = min(base_backoff, max(0.0, max_backoff - capped))
        return capped + self._rng.uniform(0.0, jitter_cap)

    def _embed_batch(
        self,
        texts: Sequence[str],
        *,
        task_type: str,
        deadline: float | None,
    ) -> list[list[float]]:
        client = self._get_client()
        max_retries = self._settings.llm_max_backoff_retries
        for attempt in range(max_retries + 1):
            self._limiter.acquire(1.0, deadline=deadline)
            timeout_ms = self._compute_call_timeout_ms(deadline)
            config = types.EmbedContentConfig(
                task_type=task_type,
                output_dimensionality=self._dimensions,
                http_options=types.HttpOptions(timeout=timeout_ms),
            )
            try:
                response = client.models.embed_content(
                    model=self._model,
                    contents=list(texts),
                    config=config,
                )
                embeddings = getattr(response, "embeddings", None) or []
                if len(embeddings) != len(texts):
                    raise EmbeddingError(
                        f"Expected {len(texts)} embeddings from {self._model}, "
                        f"got {len(embeddings)}"
                    )
                vectors: list[list[float]] = []
                for item in embeddings:
                    raw = [float(v) for v in item.values]
                    if len(raw) != self._dimensions:
                        raise EmbeddingError(
                            f"Expected vector dim {self._dimensions}, got {len(raw)}"
                        )
                    vectors.append(l2_normalize(raw) if self._dimensions < 3072 else raw)
                return vectors
            except BudgetExceededError:
                raise
            except EmbeddingError:
                raise
            except Exception as exc:
                if not is_transient_error(exc) or attempt >= max_retries:
                    raise EmbeddingError(
                        f"Embedding request failed ({self._model}): {exc}"
                    ) from exc
                delay = self._compute_backoff(attempt, exc)
                if deadline is not None and self._clock() + delay > deadline:
                    raise BudgetExceededError(
                        f"Embedding backoff ({delay:.2f}s) exceeds wall-clock budget"
                    ) from exc
                logger.warning(
                    "Embedding transient error (%s; attempt %d/%d); backing off %.2fs",
                    type(exc).__name__,
                    attempt + 1,
                    max_retries + 1,
                    delay,
                )
                self._sleep(delay)
        raise EmbeddingError(f"Exhausted retries for {self._model}")

    def embed_documents(
        self, texts: Sequence[str], *, deadline: float | None = None
    ) -> list[list[float]]:
        if not texts:
            return []
        results: list[list[float]] = []
        for start in range(0, len(texts), self._batch_size):
            batch = texts[start : start + self._batch_size]
            results.extend(
                self._embed_batch(batch, task_type="RETRIEVAL_DOCUMENT", deadline=deadline)
            )
        return results

    def embed_query(self, text: str, *, deadline: float | None = None) -> list[float]:
        vectors = self._embed_batch([text], task_type="CODE_RETRIEVAL_QUERY", deadline=deadline)
        return vectors[0]
