from __future__ import annotations

from contextlib import nullcontext
from typing import Any

from agent.schemas import LLMUsageRecord, ModelTask
from config import Settings
from observability.langfuse_tracer import LangfuseTracer, NoOpTracer, build_tracer


class FakeLangfuseClient:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.observations: list[tuple[str, str, dict[str, Any]]] = []
        self.flushed = 0

    def start_as_current_observation(self, **kwargs: Any) -> Any:
        if self.fail:
            raise RuntimeError("langfuse unreachable")
        self.observations.append((kwargs["as_type"], kwargs["name"], kwargs))
        return nullcontext()

    def flush(self) -> None:
        if self.fail:
            raise RuntimeError("flush failed")
        self.flushed += 1


def test_build_tracer_returns_noop_when_keys_unset() -> None:
    tracer = build_tracer(Settings(_env_file=None))  # type: ignore[call-arg]
    assert isinstance(tracer, NoOpTracer)
    with tracer.start_run(run_id="r1", fixture_id="f1"):
        tracer.record_node("ingest", step=1)
        tracer.record_generation(
            LLMUsageRecord(task=ModelTask.TRIAGE, provider="gemini", model="m", attempts=1)
        )
    tracer.flush()


def test_langfuse_tracer_records_run_node_generation_and_flushes() -> None:
    client = FakeLangfuseClient()
    tracer = LangfuseTracer(client)
    with tracer.start_run(run_id="r1", fixture_id="sample_bug_01"):
        tracer.record_node("patch", step=4, payload={"attempt": 1})
        tracer.record_generation(
            LLMUsageRecord(
                task=ModelTask.PATCH,
                provider="gemini",
                model="gemini-3.8-flash",
                attempts=1,
                input_tokens=100,
                output_tokens=50,
                latency_seconds=1.5,
            )
        )
    tracer.flush()

    assert [(t, n) for t, n, _ in client.observations] == [
        ("span", "patchpilot.run:sample_bug_01"),
        ("span", "node.patch"),
        ("generation", "llm.patch"),
    ]
    assert client.observations[2][2]["usage_details"] == {"input": 100, "output": 50}
    assert client.flushed == 1


def test_langfuse_tracer_swallows_telemetry_errors() -> None:
    tracer = LangfuseTracer(FakeLangfuseClient(fail=True))
    with tracer.start_run(run_id="r1", fixture_id="f1"):
        tracer.record_node("ingest", step=1)
        tracer.record_generation(
            LLMUsageRecord(task=ModelTask.TRIAGE, provider="gemini", model="m", attempts=1)
        )
    tracer.flush()
