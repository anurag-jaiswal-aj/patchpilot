from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from agent.router import LLMRouter, StructuredLLMClient
from config import Settings
from db.runs import PostgresRunRepository, RepositoryRateLimiter, RunRepository
from integrations.github_pr import PRPublisher
from integrations.github_repo import fetch_public_github_repo
from observability.langfuse_tracer import RunTracer
from resilience import SlidingWindowRateLimiter
from retrieval.hybrid import CodeRetriever
from routes import build_health_router, build_metrics_router, build_runs_router
from routes.deps import (
    ALLOWED_CORS_HEADERS,
    DATASETS_ROOT,
    ActionIngestRequest,
    AppContext,
    ApproveResponse,
    CreateRunRequest,
    DecisionRequest,
    FixtureInfo,
    RepoFetcher,
    RunDetailResponse,
    RunEventHub,
    build_default_retriever,
    default_pr_publisher,
    default_repository,
    default_sandbox,
    extract_client_ip,
    format_sse,
    list_fixtures,
    resolve_fixture_dir,
    scrub_secrets,
)
from sandbox.base import SandboxProvider

logger = logging.getLogger(__name__)

# Backwards-compatible aliases for callers and unit tests.
_DATASETS_ROOT = DATASETS_ROOT
_scrub_secrets = scrub_secrets
_extract_client_ip = extract_client_ip
_list_fixtures = list_fixtures
_resolve_fixture_dir = resolve_fixture_dir
_format_sse = format_sse
_default_repository = default_repository
_default_pr_publisher = default_pr_publisher
_default_sandbox = default_sandbox
_build_default_retriever = build_default_retriever

__all__ = [
    "ActionIngestRequest",
    "ApproveResponse",
    "CreateRunRequest",
    "DecisionRequest",
    "FixtureInfo",
    "RepoFetcher",
    "RunDetailResponse",
    "RunEventHub",
    "app",
    "create_app",
]


def create_app(
    settings: Settings | None = None,
    *,
    repository: RunRepository | None = None,
    pr_publisher: PRPublisher | None = None,
    router: StructuredLLMClient | None = None,
    sandbox: SandboxProvider | None = None,
    retriever: CodeRetriever | None = None,
    tracer: RunTracer | None = None,
    repo_fetcher: RepoFetcher | None = None,
    public_rate_limiter: SlidingWindowRateLimiter | RepositoryRateLimiter | None = None,
    github_transport: httpx.AsyncBaseTransport | None = None,
    datasets_root: Path = DATASETS_ROOT,
) -> FastAPI:
    cfg = settings or Settings()
    if cfg.sandbox_provider == "ci_runner":
        raise RuntimeError("SANDBOX_PROVIDER='ci_runner' is forbidden in the FastAPI server.")
    if repository is not None:
        repo = repository
        storage_backend = "postgres" if isinstance(repo, PostgresRunRepository) else "memory"
    else:
        repo, storage_backend = default_repository(cfg)
    publisher = pr_publisher or default_pr_publisher(cfg)
    fetcher: RepoFetcher = repo_fetcher or fetch_public_github_repo
    byok_limiter: SlidingWindowRateLimiter | RepositoryRateLimiter = (
        public_rate_limiter
        or RepositoryRateLimiter(
            repo,
            max_requests=cfg.public_byok_rate_limit_per_hour,
            window_seconds=3600.0,
        )
    )
    sync_limiter = SlidingWindowRateLimiter(max_requests=10, window_seconds=60.0)
    hub = RunEventHub()
    tasks: set[asyncio.Task[None]] = set()

    def _make_router(run_settings: Settings) -> StructuredLLMClient:
        return LLMRouter(settings=run_settings)

    ctx = AppContext(
        cfg=cfg,
        repo=repo,
        storage_backend=storage_backend,
        publisher=publisher,
        llm_router=router,
        sandbox=sandbox,
        retriever=retriever,
        tracer=tracer,
        fetcher=fetcher,
        byok_limiter=byok_limiter,
        sync_limiter=sync_limiter,
        hub=hub,
        tasks=tasks,
        datasets_root=datasets_root,
        github_transport=github_transport,
        router_factory=_make_router,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if cfg.app_env == "production" and ctx.configured_api_token() is None:
            raise RuntimeError(
                "PATCHPILOT_API_TOKEN must be configured when APP_ENV=production"
            )
        repo.ensure_schema()
        recovered = repo.recover_stale_runs(
            reason="Interrupted by server restart (in-process worker)"
        )
        if recovered > 0:
            logger.warning("Recovered %d stale QUEUED/RUNNING run(s) as FAILED", recovered)
        yield

    app = FastAPI(title="PatchPilot API", version="2.0.0", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=ALLOWED_CORS_HEADERS,
    )
    app.state.repository = repo
    app.state.event_hub = hub
    app.state.tasks = tasks

    app.include_router(build_health_router(ctx))
    app.include_router(build_metrics_router(ctx))
    app.include_router(build_runs_router(ctx))
    return app


app = create_app()
