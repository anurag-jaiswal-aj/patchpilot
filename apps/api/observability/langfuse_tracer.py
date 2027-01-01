from __future__ import annotations

import logging
from contextlib import AbstractContextManager, nullcontext
from typing import Any, Protocol

from agent.schemas import LLMUsageRecord
from config import Settings

logger = logging.getLogger(__name__)


class RunTracer(Protocol):
    def start_run(
        self,
        *,
        run_id: str,
        fixture_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> AbstractContextManager[Any]: ...

    def record_node(
        self,
        node: str,
        *,
        step: int,
        payload: dict[str, Any] | None = None,
    ) -> None: ...

    def record_generation(self, usage: LLMUsageRecord) -> None: ...

    def flush(self) -> None: ...


class NoOpTracer:
    def start_run(
        self,
        *,
        run_id: str,
        fixture_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> AbstractContextManager[Any]:
        del run_id, fixture_id, metadata
        return nullcontext()

    def record_node(
        self,
        node: str,
        *,
        step: int,
        payload: dict[str, Any] | None = None,
    ) -> None:
        del node, step, payload

    def record_generation(self, usage: LLMUsageRecord) -> None:
        del usage

    def flush(self) -> None:
        return None


class LangfuseTracer:
    """Lightweight Langfuse tracer limited to run, node, and LLM generation units."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def _open_observation(
        self,
        *,
        as_type: str,
        name: str,
        kwargs: dict[str, Any],
    ) -> AbstractContextManager[Any]:
        if hasattr(self._client, "start_as_current_observation"):
            return self._client.start_as_current_observation(  # type: ignore[no-any-return]
                as_type=as_type,
                name=name,
                **kwargs,
            )
        method_name = (
            "start_as_current_generation"
            if as_type == "generation"
            else "start_as_current_span"
        )
        method = getattr(self._client, method_name, None)
        if method is None:
            return nullcontext()
        return method(name=name, **kwargs)  # type: ignore[no-any-return]

    def start_run(
        self,
        *,
        run_id: str,
        fixture_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> AbstractContextManager[Any]:
        try:
            meta = {"run_id": run_id, "fixture_id": fixture_id, **(metadata or {})}
            return self._open_observation(
                as_type="span",
                name=f"patchpilot.run:{fixture_id}",
                kwargs={"metadata": meta},
            )
        except Exception as exc:
            logger.warning("Langfuse start_run failed: %s", exc)
            return nullcontext()

    def record_node(
        self,
        node: str,
        *,
        step: int,
        payload: dict[str, Any] | None = None,
    ) -> None:
        try:
            ctx = self._open_observation(
                as_type="span",
                name=f"node.{node}",
                kwargs={"metadata": {"step": step, **(payload or {})}},
            )
            with ctx:
                return
        except Exception as exc:
            logger.warning("Langfuse record_node failed: %s", exc)

    def record_generation(self, usage: LLMUsageRecord) -> None:
        try:
            ctx = self._open_observation(
                as_type="generation",
                name=f"llm.{usage.task.value}",
                kwargs={
                    "model": f"{usage.provider}/{usage.model}",
                    "usage_details": {
                        "input": usage.input_tokens,
                        "output": usage.output_tokens,
                    },
                    "metadata": {
                        "attempts": usage.attempts,
                        "latency_seconds": round(usage.latency_seconds, 3),
                    },
                },
            )
            with ctx:
                return
        except Exception as exc:
            logger.warning("Langfuse record_generation failed: %s", exc)

    def flush(self) -> None:
        try:
            self._client.flush()
        except Exception as exc:
            logger.warning("Langfuse flush failed: %s", exc)


def build_tracer(settings: Settings) -> RunTracer:
    pub = settings.langfuse_public_key.get_secret_value() if settings.langfuse_public_key else ""
    sec = settings.langfuse_secret_key.get_secret_value() if settings.langfuse_secret_key else ""
    if not pub or not sec:
        return NoOpTracer()
    try:
        from langfuse import Langfuse

        client = Langfuse(
            public_key=pub,
            secret_key=sec,
            host=settings.langfuse_base_url,
        )
        return LangfuseTracer(client)
    except Exception as exc:
        logger.warning("Langfuse unavailable (%s); falling back to NoOpTracer", exc)
        return NoOpTracer()
