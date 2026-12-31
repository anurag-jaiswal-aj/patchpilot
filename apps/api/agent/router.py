from __future__ import annotations

import json
import logging
import random
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Generic, Protocol, TypeVar

import httpx
from google import genai
from openai import APITimeoutError, OpenAI
from pydantic import BaseModel
from requests.exceptions import Timeout as RequestsTimeout

from agent.schemas import LLMUsageRecord, ModelTask
from config import Settings

logger = logging.getLogger(__name__)

TModel = TypeVar("TModel", bound=BaseModel)

_TRANSIENT_HTTP_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_TIMEOUT_EXCEPTIONS = (TimeoutError, httpx.TimeoutException, RequestsTimeout, APITimeoutError)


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


def _extract_status_code(exc: BaseException) -> int | None:
    for attr in ("code", "status_code"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    response = getattr(exc, "response", None)
    resp_status = getattr(response, "status_code", None)
    return resp_status if isinstance(resp_status, int) else None


def is_rate_limit_error(exc: BaseException) -> bool:
    return _extract_status_code(exc) == 429


def is_transient_error(exc: BaseException) -> bool:
    if isinstance(exc, _TIMEOUT_EXCEPTIONS):
        return True
    status = _extract_status_code(exc)
    return status in _TRANSIENT_HTTP_STATUS_CODES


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
        # Disable SDK-internal retries so token-bucket pacing and deadline caps stay authoritative.
        self._gemini_client = genai.Client(
            api_key=secret.get_secret_value(),
            http_options={"retry_options": {"attempts": 1}},
        )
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
            max_retries=0,
        )
        return self._groq_client

    def _compute_call_timeout(self, deadline: float | None) -> float:
        cap = self._settings.llm_per_call_timeout_seconds
        if deadline is None:
            return cap
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise BudgetExceededError("Wall-clock deadline reached before LLM request")
        return min(remaining, cap)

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
        invoke: Callable[[float], tuple[str, int, int]],
        schema: type[TModel],
        deadline: float | None,
    ) -> LLMResponse[TModel]:
        max_retries = self._settings.llm_max_backoff_retries
        started_at = self._clock()
        for attempt in range(max_retries + 1):
            limiter.acquire(1.0, deadline=deadline)
            call_timeout = self._compute_call_timeout(deadline)
            try:
                raw_text, in_tokens, out_tokens = invoke(call_timeout)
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
                if not is_transient_error(exc):
                    raise
                if attempt >= max_retries:
                    raise
                delay = self._compute_backoff(attempt, exc)
                if deadline is not None and self._clock() + delay > deadline:
                    raise BudgetExceededError(
                        f"{provider} transient error backoff ({delay:.2f}s) exceeds wall-clock"
                        " budget"
                    ) from exc
                logger.warning(
                    "%s transient error for %s (%s; attempt %d/%d); backing off %.2fs",
                    provider,
                    model,
                    type(exc).__name__,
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

    def _call_gemini(
        self,
        *,
        client: Any,
        model: str,
        thinking_level: str,
        task: ModelTask,
        system_instruction: str,
        prompt: str,
        schema: type[TModel],
        deadline: float | None,
    ) -> LLMResponse[TModel]:
        def _invoke(timeout_seconds: float) -> tuple[str, int, int]:
            interaction = client.interactions.create(
                model=model,
                system_instruction=system_instruction,
                input=prompt,
                store=False,
                timeout=timeout_seconds,
                generation_config={"thinking_level": thinking_level},
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": schema.model_json_schema(),
                },
            )
            output_text = getattr(interaction, "output_text", None)
            if not output_text:
                raise RouterError(f"Gemini {model} returned empty output_text")
            in_tokens, out_tokens = _extract_gemini_tokens(getattr(interaction, "usage", None))
            return str(output_text), in_tokens, out_tokens

        return self._call_with_backoff(
            provider="gemini",
            model=model,
            task=task,
            limiter=self._gemini_limiter,
            invoke=_invoke,
            schema=schema,
            deadline=deadline,
        )

    def _call_groq(
        self,
        *,
        client: Any,
        task: ModelTask,
        system_instruction: str,
        prompt: str,
        schema: type[TModel],
        deadline: float | None,
    ) -> LLMResponse[TModel]:
        groq_model = self._settings.groq_fallback_model
        groq_system = _build_groq_system_prompt(system_instruction, schema)

        def _invoke(timeout_seconds: float) -> tuple[str, int, int]:
            completion = client.chat.completions.create(
                model=groq_model,
                timeout=timeout_seconds,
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

        return self._call_with_backoff(
            provider="groq",
            model=groq_model,
            task=task,
            limiter=self._groq_limiter,
            invoke=_invoke,
            schema=schema,
            deadline=deadline,
        )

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

        last_transient_error: Exception | None = None
        if gemini_client is not None:
            primary_model = self._gemini_model_for(task)
            primary_thinking = "low" if task == ModelTask.TRIAGE else "medium"
            try:
                return self._call_gemini(
                    client=gemini_client,
                    model=primary_model,
                    thinking_level=primary_thinking,
                    task=task,
                    system_instruction=system_instruction,
                    prompt=prompt,
                    schema=schema,
                    deadline=deadline,
                )
            except BudgetExceededError:
                raise
            except Exception as exc:
                if not is_transient_error(exc):
                    raise RouterError(f"Gemini call failed ({primary_model}): {exc}") from exc
                last_transient_error = exc
                if groq_client is not None:
                    logger.warning(
                        "Gemini %s exhausted transient retries; falling back to Groq %s",
                        primary_model,
                        self._settings.groq_fallback_model,
                    )
                elif (
                    task == ModelTask.PATCH
                    and self._settings.gemini_triage_model != primary_model
                ):
                    downgrade_model = self._settings.gemini_triage_model
                    logger.warning(
                        "Gemini %s exhausted transient retries with no Groq key; "
                        "downgrading PATCH to %s",
                        primary_model,
                        downgrade_model,
                    )
                    try:
                        return self._call_gemini(
                            client=gemini_client,
                            model=downgrade_model,
                            thinking_level="low",
                            task=task,
                            system_instruction=system_instruction,
                            prompt=prompt,
                            schema=schema,
                            deadline=deadline,
                        )
                    except BudgetExceededError:
                        raise
                    except Exception as downgrade_exc:
                        raise RouterError(
                            f"Gemini downgrade call failed ({downgrade_model}): {downgrade_exc}"
                        ) from downgrade_exc
                else:
                    raise RouterError(
                        f"Gemini call failed ({primary_model}): {exc}"
                    ) from exc

        if groq_client is not None:
            try:
                return self._call_groq(
                    client=groq_client,
                    task=task,
                    system_instruction=system_instruction,
                    prompt=prompt,
                    schema=schema,
                    deadline=deadline,
                )
            except BudgetExceededError:
                raise
            except Exception as exc:
                raise RouterError(
                    f"Groq fallback failed ({self._settings.groq_fallback_model}): {exc}"
                ) from (last_transient_error or exc)

        raise RouterError("No LLM provider succeeded")
