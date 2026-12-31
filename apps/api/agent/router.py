from __future__ import annotations

import json
import logging
import random
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Generic, Protocol, TypeVar

from google import genai
from openai import OpenAI
from pydantic import BaseModel

from agent.schemas import LLMUsageRecord, ModelTask
from config import Settings

logger = logging.getLogger(__name__)

TModel = TypeVar("TModel", bound=BaseModel)


class BudgetExceededError(RuntimeError):
    """Raised when an operation would exceed the run's wall-clock deadline."""


class RouterError(RuntimeError):
    """Raised when LLM routing fails across available providers."""


class StructuredLLMClient(Protocol):
    def generate_structured(
        self,
        task: ModelTask,
        *,
        system_instruction: str,
        prompt: str,
        schema: type[TModel],
        deadline: float | None = None,
    ) -> LLMResponse[TModel]: ...


@dataclass(frozen=True)
class LLMResponse(Generic[TModel]):
    parsed: TModel
    usage: LLMUsageRecord


class TokenBucketRateLimiter:
    def __init__(
        self,
        *,
        capacity: float,
        refill_per_second: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if capacity <= 0 or refill_per_second <= 0:
            raise ValueError("capacity and refill_per_second must be positive")
        self._capacity = capacity
        self._refill_per_second = refill_per_second
        self._tokens = capacity
        self._clock = clock
        self._sleep = sleep
        self._last_refill = clock()
        self._lock = threading.Lock()

    def _refill_locked(self, now: float) -> None:
        elapsed = max(0.0, now - self._last_refill)
        if elapsed > 0:
            self._tokens = min(self._capacity, self._tokens + elapsed * self._refill_per_second)
            self._last_refill = now

    def acquire(self, tokens: float = 1.0, *, deadline: float | None = None) -> None:
        if tokens <= 0 or tokens > self._capacity:
            raise ValueError(f"Requested tokens ({tokens}) must be in (0, {self._capacity}]")
        while True:
            with self._lock:
                now = self._clock()
                self._refill_locked(now)
                if self._tokens >= tokens:
                    self._tokens -= tokens
                    return
                wait_seconds = (tokens - self._tokens) / self._refill_per_second
                if deadline is not None and now + wait_seconds > deadline:
                    raise BudgetExceededError(
                        f"Rate limiter wait ({wait_seconds:.2f}s) exceeds remaining wall-clock"
                        " budget"
                    )
            self._sleep(wait_seconds)


def is_rate_limit_error(exc: BaseException) -> bool:
    if getattr(exc, "code", None) == 429 or getattr(exc, "status_code", None) == 429:
        return True
    response = getattr(exc, "response", None)
    return getattr(response, "status_code", None) == 429


def extract_retry_after(exc: BaseException) -> float | None:
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if not headers:
        return None
    raw = headers.get("retry-after") or headers.get("Retry-After")
    if raw is None:
        return None
    try:
        parsed = float(raw)
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 0 else None


def _extract_gemini_tokens(usage: Any) -> tuple[int, int]:
    if usage is None:
        return 0, 0
    input_tokens = getattr(usage, "total_input_tokens", None)
    if input_tokens is None:
        input_tokens = getattr(usage, "input_tokens", 0)
    output_tokens = getattr(usage, "total_output_tokens", None)
    if output_tokens is None:
        output_tokens = getattr(usage, "output_tokens", 0)
    return int(input_tokens or 0), int(output_tokens or 0)


def _extract_openai_tokens(usage: Any) -> tuple[int, int]:
    if usage is None:
        return 0, 0
    input_tokens = getattr(usage, "prompt_tokens", 0)
    output_tokens = getattr(usage, "completion_tokens", 0)
    return int(input_tokens or 0), int(output_tokens or 0)


def _build_groq_system_prompt(system_instruction: str, schema: type[BaseModel]) -> str:
    schema_json = json.dumps(schema.model_json_schema(), indent=2)
    return (
        f"{system_instruction}\n\n"
        "Respond with a single valid JSON object only (no markdown fences, no prose). "
        "It must conform strictly to this JSON Schema:\n"
        f"{schema_json}"
    )


class LLMRouter:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        gemini_client: Any | None = None,
        groq_client: Any | None = None,
        gemini_limiter: TokenBucketRateLimiter | None = None,
        groq_limiter: TokenBucketRateLimiter | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
    ) -> None:
        self._settings = settings or Settings()
        self._gemini_client = gemini_client
        self._groq_client = groq_client
        self._clock = clock
        self._sleep = sleep
        self._rng = rng or random.Random()
        self._gemini_limiter = gemini_limiter or TokenBucketRateLimiter(
            capacity=min(self._settings.gemini_rpm, 2.0),
            refill_per_second=self._settings.gemini_rpm / 60.0,
            clock=clock,
            sleep=sleep,
        )
        self._groq_limiter = groq_limiter or TokenBucketRateLimiter(
            capacity=min(self._settings.groq_rpm, 2.0),
            refill_per_second=self._settings.groq_rpm / 60.0,
            clock=clock,
            sleep=sleep,
        )

    def _get_gemini_client(self) -> Any | None:
        if self._gemini_client is not None:
            return self._gemini_client
        secret = self._settings.gemini_api_key
        if secret is None or not secret.get_secret_value():
            return None
        self._gemini_client = genai.Client(api_key=secret.get_secret_value())
        return self._gemini_client

    def _get_groq_client(self) -> Any | None:
        if self._groq_client is not None:
            return self._groq_client
        secret = self._settings.groq_api_key
        if secret is None or not secret.get_secret_value():
            return None
        self._groq_client = OpenAI(
            base_url=self._settings.groq_base_url,
            api_key=secret.get_secret_value(),
        )
        return self._groq_client

    def _compute_backoff(self, attempt: int, exc: BaseException) -> float:
        max_backoff = self._settings.llm_max_backoff_seconds
        base_backoff = self._settings.llm_base_backoff_seconds
        retry_after = extract_retry_after(exc)
        if retry_after is not None:
            return min(max_backoff, max(0.0, retry_after))
        capped = min(max_backoff, base_backoff * (2**attempt))
        jitter_cap = min(base_backoff, max(0.0, max_backoff - capped))
        return capped + self._rng.uniform(0.0, jitter_cap)

    def _call_with_backoff(
        self,
        *,
        provider: str,
        model: str,
        task: ModelTask,
        limiter: TokenBucketRateLimiter,
        invoke: Callable[[], tuple[str, int, int]],
        schema: type[TModel],
        deadline: float | None,
    ) -> LLMResponse[TModel]:
        max_retries = self._settings.llm_max_backoff_retries
        started_at = self._clock()
        for attempt in range(max_retries + 1):
            limiter.acquire(1.0, deadline=deadline)
            try:
                raw_text, in_tokens, out_tokens = invoke()
                parsed = schema.model_validate_json(raw_text)
                return LLMResponse(
                    parsed=parsed,
                    usage=LLMUsageRecord(
                        task=task,
                        provider=provider,
                        model=model,
                        attempts=attempt + 1,
                        input_tokens=in_tokens,
                        output_tokens=out_tokens,
                        latency_seconds=max(0.0, self._clock() - started_at),
                    ),
                )
            except Exception as exc:
                if not is_rate_limit_error(exc):
                    raise
                if attempt >= max_retries:
                    raise
                delay = self._compute_backoff(attempt, exc)
                if deadline is not None and self._clock() + delay > deadline:
                    raise BudgetExceededError(
                        f"{provider} HTTP 429 backoff ({delay:.2f}s) exceeds wall-clock budget"
                    ) from exc
                logger.warning(
                    "%s returned HTTP 429 for %s (attempt %d/%d); backing off %.2fs",
                    provider,
                    model,
                    attempt + 1,
                    max_retries + 1,
                    delay,
                )
                self._sleep(delay)
        raise RouterError(f"Exhausted retries for {provider}:{model}")

    def _gemini_model_for(self, task: ModelTask) -> str:
        if task == ModelTask.TRIAGE:
            return self._settings.gemini_triage_model
        return self._settings.gemini_patch_model

    def generate_structured(
        self,
        task: ModelTask,
        *,
        system_instruction: str,
        prompt: str,
        schema: type[TModel],
        deadline: float | None = None,
    ) -> LLMResponse[TModel]:
        gemini_client = self._get_gemini_client()
        groq_client = self._get_groq_client()
        if gemini_client is None and groq_client is None:
            raise RouterError(
                "No LLM provider configured. Set GEMINI_API_KEY (or GROQ_API_KEY) in .env."
            )

        gemini_rate_limit_error: Exception | None = None
        if gemini_client is not None:
            gemini_model = self._gemini_model_for(task)
            thinking_level = "low" if task == ModelTask.TRIAGE else "medium"

            def _invoke_gemini() -> tuple[str, int, int]:
                interaction = gemini_client.interactions.create(
                    model=gemini_model,
                    system_instruction=system_instruction,
                    input=prompt,
                    store=False,
                    generation_config={"thinking_level": thinking_level},
                    response_format={
                        "type": "text",
                        "mime_type": "application/json",
                        "schema": schema.model_json_schema(),
                    },
                )
                output_text = getattr(interaction, "output_text", None)
                if not output_text:
                    raise RouterError(f"Gemini {gemini_model} returned empty output_text")
                in_tokens, out_tokens = _extract_gemini_tokens(getattr(interaction, "usage", None))
                return str(output_text), in_tokens, out_tokens

            try:
                return self._call_with_backoff(
                    provider="gemini",
                    model=gemini_model,
                    task=task,
                    limiter=self._gemini_limiter,
                    invoke=_invoke_gemini,
                    schema=schema,
                    deadline=deadline,
                )
            except BudgetExceededError:
                raise
            except Exception as exc:
                if is_rate_limit_error(exc) and groq_client is not None:
                    gemini_rate_limit_error = exc
                    logger.warning(
                        "Gemini %s exhausted 429 retries; falling back to Groq %s",
                        gemini_model,
                        self._settings.groq_fallback_model,
                    )
                else:
                    raise RouterError(f"Gemini call failed ({gemini_model}): {exc}") from exc

        if groq_client is not None:
            groq_model = self._settings.groq_fallback_model
            groq_system = _build_groq_system_prompt(system_instruction, schema)

            def _invoke_groq() -> tuple[str, int, int]:
                completion = groq_client.chat.completions.create(
                    model=groq_model,
                    messages=[
                        {"role": "system", "content": groq_system},
                        {"role": "user", "content": prompt},
                    ],
                    response_format={"type": "json_object"},
                )
                choices = getattr(completion, "choices", None)
                content = choices[0].message.content if choices else None
                if not content:
                    raise RouterError(f"Groq {groq_model} returned empty message content")
                in_tokens, out_tokens = _extract_openai_tokens(getattr(completion, "usage", None))
                return str(content), in_tokens, out_tokens

            try:
                return self._call_with_backoff(
                    provider="groq",
                    model=groq_model,
                    task=task,
                    limiter=self._groq_limiter,
                    invoke=_invoke_groq,
                    schema=schema,
                    deadline=deadline,
                )
            except BudgetExceededError:
                raise
            except Exception as exc:
                raise RouterError(f"Groq fallback failed ({groq_model}): {exc}") from (
                    gemini_rate_limit_error or exc
                )

        raise RouterError("No LLM provider succeeded")
