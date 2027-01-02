from __future__ import annotations

import asyncio
import hmac
import json
import logging
import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from fastapi import Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from agent.router import LLMRouter, StructuredLLMClient
from agent.schemas import ProofBundle, PRResult, RiskLevel, RunStatus
from agent.workspace import LoadedWorkspace
from config import REPO_ROOT, Settings
from db.runs import (
    InMemoryRunRepository,
    PostgresRunRepository,
    RepositoryRateLimiter,
    RunEventRecord,
    RunRecord,
    RunRepository,
)
from integrations.github_pr import DryRunPRPublisher, GitHubPRPublisher, PRPublisher
from integrations.proof_bundle import derive_public_key_info
from observability.langfuse_tracer import RunTracer
from resilience import SlidingWindowRateLimiter
from retrieval.embeddings import GeminiEmbeddingProvider
from retrieval.hybrid import CodeRetriever, HybridCodeRetriever
from retrieval.store import PgVectorRetrievalStore
from sandbox.base import SandboxProvider
from sandbox.factory import build_sandbox_provider

logger = logging.getLogger(__name__)

DATASETS_ROOT = (REPO_ROOT / "evals" / "dataset").resolve()
SSE_TERMINAL_EVENTS = frozenset({"run.completed", "run.failed", "hitl.approved", "hitl.rejected"})
SSE_KEEPALIVE_SECONDS = 15.0
ALLOWED_CORS_HEADERS = [
    "Authorization",
    "Content-Type",
    "Last-Event-ID",
    "X-Gemini-Api-Key",
    "X-Groq-Api-Key",
]
SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")

RepoFetcher = Callable[..., Awaitable[LoadedWorkspace]]


def scrub_secrets(text: str, secrets: Sequence[str | None]) -> str:
    cleaned = text
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def extract_client_ip(request: Request, *, trust_proxy_headers: bool) -> str:
    if trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for", "")
        hops = [part.strip() for part in forwarded.split(",") if part.strip()]
        if hops:
            return hops[-1]
    return request.client.host if request.client else "unknown"


class CreateRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fixture: str | None = None
    repo_url: str | None = None
    ref: str | None = None
    test_command: str | None = None
    regression_command: str | None = None
    hybrid: bool = False
    flaky_check: bool | None = None
    force: bool = False
    open_pr: bool | None = None


class RunDetailResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    run: RunRecord
    events: list[RunEventRecord]
    proof_bundle: ProofBundle | None = None


class DecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str = ""


class ApproveResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    run: RunRecord
    pr: PRResult


class FixtureInfo(BaseModel):
    model_config = ConfigDict(frozen=True)

    fixture_id: str
    description: str = ""
    expected_exception: str | None = None
    failing_test: str | None = None


class ActionIngestRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    run_id: str | None = None
    fixture_id: str = Field(min_length=1, max_length=120)
    repo_url: str | None = Field(default=None, max_length=256)
    status: RunStatus
    risk_level: RiskLevel | None = None
    risk_reasons: list[str] = Field(default_factory=list, max_length=30)
    final_diff: str = Field(default="", max_length=64_000)
    pr_url: str | None = Field(default=None, max_length=300)
    bot_commit_sha: str | None = Field(default=None, max_length=64)
    usage_json: list[dict[str, Any]] = Field(default_factory=list, max_length=40)
    proof_bundle: ProofBundle


def list_fixtures(datasets_root: Path) -> list[FixtureInfo]:
    root = datasets_root.resolve()
    if not root.is_dir():
        return []
    fixtures: list[FixtureInfo] = []
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if entry.name.startswith("."):
            continue
        resolved = entry.resolve()
        if not resolved.is_relative_to(root) or not resolved.is_dir():
            continue
        if not (resolved / "failure.txt").is_file():
            continue
        metadata: dict[str, object] = {}
        metadata_path = resolved / "metadata.json"
        if metadata_path.is_file():
            try:
                loaded = json.loads(metadata_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    metadata = loaded
            except (OSError, json.JSONDecodeError):
                metadata = {}
        expected_exc = metadata.get("expected_exception")
        failing_test = metadata.get("failing_test")
        fixtures.append(
            FixtureInfo(
                fixture_id=str(metadata.get("fixture_id") or entry.name),
                description=str(metadata.get("description") or ""),
                expected_exception=str(expected_exc) if expected_exc else None,
                failing_test=str(failing_test) if failing_test else None,
            )
        )
    fixtures.sort(key=lambda item: item.fixture_id)
    return fixtures


class RunEventHub:
    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[RunEventRecord]]] = {}

    def subscribe(self, run_id: str) -> asyncio.Queue[RunEventRecord]:
        queue: asyncio.Queue[RunEventRecord] = asyncio.Queue(maxsize=256)
        self._subscribers.setdefault(run_id, set()).add(queue)
        return queue

    def unsubscribe(self, run_id: str, queue: asyncio.Queue[RunEventRecord]) -> None:
        queues = self._subscribers.get(run_id)
        if not queues:
            return
        queues.discard(queue)
        if not queues:
            del self._subscribers[run_id]

    def publish(self, event: RunEventRecord) -> None:
        for queue in list(self._subscribers.get(event.run_id, ())):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                logger.warning("Dropping live SSE event seq=%d for slow subscriber", event.seq)


def resolve_fixture_dir(fixture_name: str, datasets_root: Path = DATASETS_ROOT) -> Path:
    raw = fixture_name.strip()
    if not raw or "\x00" in raw or "\\" in raw:
        raise HTTPException(status_code=400, detail="Invalid fixture name")
    candidate = (datasets_root / raw).resolve()
    root = datasets_root.resolve()
    if candidate == root or not candidate.is_relative_to(root):
        raise HTTPException(status_code=400, detail="Fixture path must stay inside evals/dataset/")
    if not candidate.is_dir():
        raise HTTPException(status_code=404, detail=f"Fixture not found: {raw}")
    return candidate


def format_sse(event: RunEventRecord) -> str:
    payload = json.dumps(
        {
            "run_id": event.run_id,
            "seq": event.seq,
            "event_type": event.event_type,
            "payload": event.payload_json,
            "created_at": event.created_at.isoformat(),
        }
    )
    return f"id: {event.seq}\nevent: {event.event_type}\ndata: {payload}\n\n"


def default_repository(settings: Settings) -> tuple[RunRepository, str]:
    if settings.database_url and settings.database_url.get_secret_value():
        migration_url = (
            settings.database_url_unpooled.get_secret_value()
            if settings.database_url_unpooled
            else None
        )
        return (
            PostgresRunRepository(
                settings.database_url.get_secret_value(),
                migration_url=migration_url,
            ),
            "postgres",
        )
    return InMemoryRunRepository(), "memory"


def default_pr_publisher(settings: Settings) -> PRPublisher:
    if settings.github_token and settings.github_token.get_secret_value():
        return GitHubPRPublisher(settings.github_token.get_secret_value())
    return DryRunPRPublisher()


def default_sandbox(settings: Settings) -> SandboxProvider:
    return build_sandbox_provider(settings)


def build_default_retriever(settings: Settings, *, hybrid: bool) -> CodeRetriever:
    store: PgVectorRetrievalStore | None = None
    embedder: GeminiEmbeddingProvider | None = None
    if hybrid and settings.database_url and settings.gemini_api_key:
        migration_url = (
            settings.database_url_unpooled.get_secret_value()
            if settings.database_url_unpooled
            else None
        )
        store = PgVectorRetrievalStore(
            settings.database_url.get_secret_value(),
            migration_url=migration_url,
            embedding_dim=settings.embedding_dimensions,
        )
        embedder = GeminiEmbeddingProvider(settings=settings)
    return HybridCodeRetriever(
        store=store,
        embedding_provider=embedder,
        mode=settings.retrieval_mode,
        pgvector_min_files=settings.retrieval_pgvector_min_files,
        top_k_chunks=settings.retrieval_top_k_chunks,
        top_k_files=settings.retrieval_top_k_files,
        rrf_k=settings.retrieval_rrf_k,
        max_total_chars=settings.retrieval_max_total_chars,
    )


def signing_key_id(settings: Settings) -> str | None:
    secret = settings.patchpilot_signing_private_key
    if secret is not None and secret.get_secret_value().strip():
        return derive_public_key_info(secret.get_secret_value())["key_id"]
    return None


@dataclass
class AppContext:
    cfg: Settings
    repo: RunRepository
    storage_backend: str
    publisher: PRPublisher
    llm_router: StructuredLLMClient | None
    sandbox: SandboxProvider | None
    retriever: CodeRetriever | None
    tracer: RunTracer | None
    fetcher: RepoFetcher
    byok_limiter: SlidingWindowRateLimiter | RepositoryRateLimiter
    sync_limiter: SlidingWindowRateLimiter
    hub: RunEventHub
    tasks: set[asyncio.Task[None]]
    datasets_root: Path
    github_transport: httpx.AsyncBaseTransport | None = None
    router_factory: Callable[[Settings], StructuredLLMClient] = (
        lambda s: LLMRouter(settings=s)
    )

    def configured_api_token(self) -> str | None:
        token_secret = self.cfg.patchpilot_api_token
        if token_secret is None:
            return None
        val = token_secret.get_secret_value().strip()
        return val or None

    def persist_and_broadcast(
        self,
        loop: asyncio.AbstractEventLoop,
        run_id: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> RunEventRecord:
        event = self.repo.append_event(run_id, event_type, payload)
        loop.call_soon_threadsafe(self.hub.publish, event)
        return event


def make_require_auth(ctx: AppContext) -> Callable[[str | None], None]:
    def _require_auth(authorization: str | None = Header(default=None)) -> None:
        token_val = ctx.configured_api_token()
        if token_val is None:
            if ctx.cfg.app_env == "production":
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=(
                        "Server auth misconfigured: PATCHPILOT_API_TOKEN "
                        "is required in production"
                    ),
                )
            return
        expected = f"Bearer {token_val}"
        if not authorization or not hmac.compare_digest(authorization, expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing bearer token",
            )

    return _require_auth
