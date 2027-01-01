from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable

import httpx
from openai import APITimeoutError as OpenAITimeoutError
from requests.exceptions import Timeout as RequestsTimeout

_TRANSIENT_HTTP_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_TIMEOUT_EXCEPTIONS: tuple[type[BaseException], ...] = (
    TimeoutError,
    httpx.TimeoutException,
    RequestsTimeout,
    OpenAITimeoutError,
)
_TIMEOUT_CLASS_NAMES = frozenset(
    {"APITimeoutError", "TimeoutException", "ReadTimeout", "ConnectTimeout", "WriteTimeout"}
)


class BudgetExceededError(RuntimeError):
    """Raised when an operation would exceed the run's wall-clock deadline."""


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
    if isinstance(exc, _TIMEOUT_EXCEPTIONS) or type(exc).__name__ in _TIMEOUT_CLASS_NAMES:
        return True
    return _extract_status_code(exc) in _TRANSIENT_HTTP_STATUS_CODES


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


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-key sliding-window rate limiter with stale bucket pruning."""

    def __init__(
        self,
        *,
        max_requests: int,
        window_seconds: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests < 1 or window_seconds <= 0:
            raise ValueError("max_requests must be >= 1 and window_seconds must be > 0")
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = self._clock()
        cutoff = now - self._window_seconds
        with self._lock:
            stale_keys: list[str] = []
            for bucket_key, timestamps in self._buckets.items():
                while timestamps and timestamps[0] <= cutoff:
                    timestamps.popleft()
                if not timestamps:
                    stale_keys.append(bucket_key)
            for stale in stale_keys:
                del self._buckets[stale]

            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = deque()
                self._buckets[key] = bucket
            if len(bucket) >= self._max_requests:
                return False
            bucket.append(now)
            return True
