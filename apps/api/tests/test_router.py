from __future__ import annotations

import json
import random
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import BaseModel

from agent.router import (
    BudgetExceededError,
    LLMRouter,
    RouterError,
    TokenBucketRateLimiter,
    extract_retry_after,
    is_rate_limit_error,
    is_transient_error,
)
from agent.schemas import ModelTask
from config import Settings


class FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class DummyOutput(BaseModel):
    answer: str
    count: int


class FakeRateLimitError(Exception):
    def __init__(self, code: int = 429, retry_after: str | None = None) -> None:
        super().__init__(f"HTTP {code}")
        self.code = code
        self.status_code = code
        headers = {"Retry-After": retry_after} if retry_after is not None else {}
        self.response = SimpleNamespace(status_code=code, headers=headers)


class FakeGeminiClient:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[dict[str, Any]] = []
        self.interactions = self

    def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


class FakeGroqClient:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[dict[str, Any]] = []
        self.chat = SimpleNamespace(completions=self)

    def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _gemini_ok(payload: dict[str, Any]) -> Any:
    return SimpleNamespace(
        output_text=json.dumps(payload),
        usage=SimpleNamespace(total_input_tokens=12, total_output_tokens=8),
    )


def _groq_ok(payload: dict[str, Any]) -> Any:
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(payload)))],
        usage=SimpleNamespace(prompt_tokens=20, completion_tokens=10),
    )


def test_settings_defaults_do_not_hardcode_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.gemini_api_key is None
    assert settings.groq_api_key is None
    assert settings.gemini_triage_model == "gemini-3.5-flash-lite"
    assert settings.gemini_patch_model == "gemini-3.8-flash"
    assert settings.groq_fallback_model == "openai/gpt-oss-120b"
    assert settings.groq_rpm == 10.0
    assert settings.agent_max_steps == 13
    assert settings.agent_max_patch_retries == 3
    assert settings.agent_max_wall_clock_seconds == 120.0
    assert settings.llm_per_call_timeout_seconds == 30.0
    assert settings.llm_model_cooldown_seconds == 60.0

    monkeypatch.setenv("EMBEDDING_DIMENSIONS", "768")
    monkeypatch.setenv("AGENT_MAX_WALL_CLOCK_SECONDS", "180")
    parsed_env = Settings(_env_file=None)  # type: ignore[call-arg]
    assert parsed_env.embedding_dimensions == 768
    assert parsed_env.agent_max_wall_clock_seconds == 180.0


def test_token_bucket_burst_wait_and_deadline() -> None:
    clock = FakeClock()
    limiter = TokenBucketRateLimiter(
        capacity=2.0,
        refill_per_second=10.0 / 60.0,
        clock=clock,
        sleep=clock.sleep,
    )
    limiter.acquire()
    limiter.acquire()
    assert clock.sleeps == []

    limiter.acquire()
    assert len(clock.sleeps) == 1
    assert clock.sleeps[0] == pytest.approx(6.0, rel=1e-6)

    with pytest.raises(BudgetExceededError):
        limiter.acquire(deadline=clock.now + 2.0)


def test_router_selects_models_and_disables_storage() -> None:
    clock = FakeClock()
    gemini = FakeGeminiClient(
        [
            _gemini_ok({"answer": "triage", "count": 1}),
            _gemini_ok({"answer": "patch", "count": 2}),
        ]
    )
    router = LLMRouter(
        Settings(_env_file=None),  # type: ignore[call-arg]
        gemini_client=gemini,
        clock=clock,
        sleep=clock.sleep,
    )

    triage_resp = router.generate_structured(
        ModelTask.TRIAGE,
        system_instruction="parse",
        prompt="trace",
        schema=DummyOutput,
    )
    patch_resp = router.generate_structured(
        ModelTask.PATCH,
        system_instruction="fix",
        prompt="bug",
        schema=DummyOutput,
    )

    assert triage_resp.parsed == DummyOutput(answer="triage", count=1)
    assert triage_resp.usage.provider == "gemini"
    assert triage_resp.usage.model == "gemini-3.5-flash-lite"
    assert patch_resp.parsed == DummyOutput(answer="patch", count=2)
    assert patch_resp.usage.model == "gemini-3.8-flash"

    assert gemini.calls[0]["store"] is False
    assert gemini.calls[0]["generation_config"]["thinking_level"] == "low"
    assert gemini.calls[0]["response_format"]["mime_type"] == "application/json"
    assert gemini.calls[0]["response_format"]["schema"] == DummyOutput.model_json_schema()
    assert gemini.calls[1]["generation_config"]["thinking_level"] == "medium"


def test_router_backs_off_with_jitter_on_429_and_succeeds() -> None:
    clock = FakeClock()
    rng = random.Random(42)
    gemini = FakeGeminiClient(
        [
            FakeRateLimitError(429),
            FakeRateLimitError(429),
            _gemini_ok({"answer": "ok", "count": 3}),
        ]
    )
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        gemini_rpm=60.0,
        llm_max_backoff_retries=3,
        llm_base_backoff_seconds=1.0,
        llm_max_backoff_seconds=16.0,
    )
    router = LLMRouter(
        settings,
        gemini_client=gemini,
        clock=clock,
        sleep=clock.sleep,
        rng=rng,
    )

    resp = router.generate_structured(
        ModelTask.TRIAGE,
        system_instruction="sys",
        prompt="usr",
        schema=DummyOutput,
    )
    assert resp.parsed.answer == "ok"
    assert resp.usage.attempts == 3
    assert len(clock.sleeps) == 2
    assert 1.0 <= clock.sleeps[0] <= 2.0
    assert 2.0 <= clock.sleeps[1] <= 3.0
    assert clock.sleeps[1] > clock.sleeps[0]


def test_router_honors_retry_after_and_deadline() -> None:
    clock = FakeClock()
    gemini = FakeGeminiClient(
        [
            FakeRateLimitError(429, retry_after="4"),
            _gemini_ok({"answer": "after", "count": 1}),
        ]
    )
    router = LLMRouter(
        Settings(_env_file=None, gemini_rpm=60.0),  # type: ignore[call-arg]
        gemini_client=gemini,
        clock=clock,
        sleep=clock.sleep,
    )
    resp = router.generate_structured(
        ModelTask.TRIAGE,
        system_instruction="sys",
        prompt="usr",
        schema=DummyOutput,
        deadline=10.0,
    )
    assert resp.parsed.answer == "after"
    assert clock.sleeps == [4.0]

    clock2 = FakeClock()
    gemini2 = FakeGeminiClient([FakeRateLimitError(429, retry_after="10")])
    router2 = LLMRouter(
        Settings(_env_file=None, gemini_rpm=60.0),  # type: ignore[call-arg]
        gemini_client=gemini2,
        clock=clock2,
        sleep=clock2.sleep,
    )
    with pytest.raises(BudgetExceededError):
        router2.generate_structured(
            ModelTask.TRIAGE,
            system_instruction="sys",
            prompt="usr",
            schema=DummyOutput,
            deadline=5.0,
        )
    assert clock2.sleeps == []


def test_router_falls_back_to_groq_and_embeds_schema_in_prompt() -> None:
    clock = FakeClock()
    gemini = FakeGeminiClient([FakeRateLimitError(429), FakeRateLimitError(429)])
    groq = FakeGroqClient([_groq_ok({"answer": "from-groq", "count": 7})])
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        gemini_rpm=60.0,
        groq_rpm=10.0,
        llm_max_backoff_retries=1,
        llm_base_backoff_seconds=0.5,
    )
    router = LLMRouter(
        settings,
        gemini_client=gemini,
        groq_client=groq,
        clock=clock,
        sleep=clock.sleep,
        rng=random.Random(0),
    )

    resp = router.generate_structured(
        ModelTask.PATCH,
        system_instruction="Fix the bug",
        prompt="Traceback here",
        schema=DummyOutput,
    )
    assert resp.parsed == DummyOutput(answer="from-groq", count=7)
    assert resp.usage.provider == "groq"
    assert resp.usage.model == "openai/gpt-oss-120b"
    assert len(groq.calls) == 1
    assert groq.calls[0]["response_format"] == {"type": "json_object"}
    system_content = groq.calls[0]["messages"][0]["content"]
    assert '"answer"' in system_content
    assert '"count"' in system_content
    assert json.dumps(DummyOutput.model_json_schema(), indent=2) in system_content


def test_router_raises_without_providers() -> None:
    router = LLMRouter(Settings(_env_file=None))  # type: ignore[call-arg]
    with pytest.raises(RouterError, match="No LLM provider configured"):
        router.generate_structured(
            ModelTask.TRIAGE,
            system_instruction="s",
            prompt="p",
            schema=DummyOutput,
        )


def test_rate_limit_error_helpers() -> None:
    err = FakeRateLimitError(429, retry_after="2.5")
    assert is_rate_limit_error(err) is True
    assert is_transient_error(err) is True
    assert extract_retry_after(err) == 2.5
    assert is_rate_limit_error(ValueError("nope")) is False
    assert is_transient_error(ValueError("nope")) is False
    for code in (500, 502, 503, 504):
        assert is_transient_error(FakeRateLimitError(code)) is True
    assert is_transient_error(TimeoutError("timed out")) is True
    genai_timeout = type("APITimeoutError", (Exception,), {})("Request timed out.")
    assert is_transient_error(genai_timeout) is True
    assert extract_retry_after(FakeRateLimitError(429, retry_after="invalid")) is None


def test_router_retries_503_and_falls_back_to_groq() -> None:
    clock = FakeClock()
    gemini = FakeGeminiClient([FakeRateLimitError(503), FakeRateLimitError(503)])
    groq = FakeGroqClient([_groq_ok({"answer": "groq-503-fallback", "count": 9})])
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        gemini_rpm=60.0,
        groq_rpm=10.0,
        llm_max_backoff_retries=1,
        llm_base_backoff_seconds=0.5,
    )
    router = LLMRouter(
        settings,
        gemini_client=gemini,
        groq_client=groq,
        clock=clock,
        sleep=clock.sleep,
        rng=random.Random(0),
    )

    resp = router.generate_structured(
        ModelTask.PATCH,
        system_instruction="Fix it",
        prompt="Traceback",
        schema=DummyOutput,
    )
    assert resp.parsed == DummyOutput(answer="groq-503-fallback", count=9)
    assert resp.usage.provider == "groq"
    assert len(gemini.calls) == 2
    assert len(groq.calls) == 1
    assert len(clock.sleeps) == 1


def test_router_clamps_per_call_timeout_to_remaining_deadline() -> None:
    clock = FakeClock(start=10.0)
    gemini = FakeGeminiClient(
        [
            _gemini_ok({"answer": "clamped-cap", "count": 1}),
            _gemini_ok({"answer": "clamped-remaining", "count": 2}),
        ]
    )
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        gemini_rpm=60.0,
        llm_per_call_timeout_seconds=30.0,
    )
    router = LLMRouter(
        settings,
        gemini_client=gemini,
        clock=clock,
        sleep=clock.sleep,
    )

    router.generate_structured(
        ModelTask.TRIAGE,
        system_instruction="sys",
        prompt="p1",
        schema=DummyOutput,
        deadline=100.0,
    )
    router.generate_structured(
        ModelTask.PATCH,
        system_instruction="sys",
        prompt="p2",
        schema=DummyOutput,
        deadline=22.5,
    )

    assert gemini.calls[0]["timeout"] == 30.0
    assert gemini.calls[1]["timeout"] == pytest.approx(12.5)

    with pytest.raises(BudgetExceededError):
        router.generate_structured(
            ModelTask.TRIAGE,
            system_instruction="sys",
            prompt="expired",
            schema=DummyOutput,
            deadline=10.0,
        )


def test_patch_downgrades_to_triage_model_when_groq_unset_and_primary_transient() -> None:
    clock = FakeClock()
    gemini = FakeGeminiClient(
        [
            FakeRateLimitError(503),
            FakeRateLimitError(503),
            _gemini_ok({"answer": "downgraded-patch", "count": 4}),
        ]
    )
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        gemini_rpm=60.0,
        llm_max_backoff_retries=1,
        llm_base_backoff_seconds=0.5,
    )
    router = LLMRouter(
        settings,
        gemini_client=gemini,
        groq_client=None,
        clock=clock,
        sleep=clock.sleep,
        rng=random.Random(1),
    )

    resp = router.generate_structured(
        ModelTask.PATCH,
        system_instruction="Fix",
        prompt="Trace",
        schema=DummyOutput,
        deadline=120.0,
    )
    assert resp.parsed == DummyOutput(answer="downgraded-patch", count=4)
    assert resp.usage.provider == "gemini"
    assert resp.usage.model == "gemini-3.5-flash-lite"
    assert [c["model"] for c in gemini.calls] == [
        "gemini-3.8-flash",
        "gemini-3.8-flash",
        "gemini-3.5-flash-lite",
    ]
    assert gemini.calls[2]["generation_config"]["thinking_level"] == "low"

