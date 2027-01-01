from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from agent.graph import BudgetConfig, run_remediation
from agent.router import LLMRouter, StructuredLLMClient
from agent.schemas import TERMINAL_OR_PAUSED_STATUSES, ProofBundle, PRResult, RunStatus
from cli import load_fixture
from config import REPO_ROOT, Settings
from db.runs import (
    InMemoryRunRepository,
    PostgresRunRepository,
    RunEventRecord,
    RunRecord,
    RunRepository,
    RunSummary,
)
from integrations.github_pr import DryRunPRPublisher, GitHubPRPublisher, PRPublisher
from observability.langfuse_tracer import RunTracer, build_tracer
from retrieval.embeddings import GeminiEmbeddingProvider
from retrieval.hybrid import CodeRetriever, HybridCodeRetriever
from retrieval.store import PgVectorRetrievalStore
from sandbox.base import SandboxProvider
from sandbox.factory import build_sandbox_provider

logger = logging.getLogger(__name__)

_DATASETS_ROOT = (REPO_ROOT / "evals" / "dataset").resolve()
_SSE_TERMINAL_EVENTS = frozenset({"run.completed", "run.failed", "hitl.approved", "hitl.rejected"})
_SSE_KEEPALIVE_SECONDS = 15.0


class CreateRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fixture: str = Field(min_length=1, description="Fixture name inside evals/dataset/.")
    repo_url: str | None = None
    hybrid: bool = False
    flaky_check: bool = False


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


def _list_fixtures(datasets_root: Path) -> list[FixtureInfo]:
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


def _resolve_fixture_dir(fixture_name: str, datasets_root: Path = _DATASETS_ROOT) -> Path:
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


def _format_sse(event: RunEventRecord) -> str:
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


def _verify_github_signature(secret: str, body: bytes, signature_header: str | None) -> bool:
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


def _default_repository(settings: Settings) -> tuple[RunRepository, str]:
    if settings.database_url and settings.database_url.get_secret_value():
        return PostgresRunRepository(settings.database_url.get_secret_value()), "postgres"
    return InMemoryRunRepository(), "memory"


def _default_pr_publisher(settings: Settings) -> PRPublisher:
    if settings.github_token and settings.github_token.get_secret_value():
        return GitHubPRPublisher(settings.github_token.get_secret_value())
    return DryRunPRPublisher()


def _default_sandbox(settings: Settings) -> SandboxProvider:
    return build_sandbox_provider(settings)


def _build_default_retriever(settings: Settings, *, hybrid: bool) -> CodeRetriever:
    store: PgVectorRetrievalStore | None = None
    embedder: GeminiEmbeddingProvider | None = None
    if hybrid and settings.database_url and settings.gemini_api_key:
        store = PgVectorRetrievalStore(
            settings.database_url.get_secret_value(),
            embedding_dim=settings.embedding_dimensions,
        )
        embedder = GeminiEmbeddingProvider(settings=settings)
    return HybridCodeRetriever(
        store=store,
        embedding_provider=embedder,
        top_k_chunks=settings.retrieval_top_k_chunks,
        top_k_files=settings.retrieval_top_k_files,
        rrf_k=settings.retrieval_rrf_k,
        max_total_chars=settings.retrieval_max_total_chars,
    )


def create_app(
    settings: Settings | None = None,
    *,
    repository: RunRepository | None = None,
    pr_publisher: PRPublisher | None = None,
    router: StructuredLLMClient | None = None,
    sandbox: SandboxProvider | None = None,
    retriever: CodeRetriever | None = None,
    tracer: RunTracer | None = None,
    datasets_root: Path = _DATASETS_ROOT,
) -> FastAPI:
    cfg = settings or Settings()
    if cfg.sandbox_provider == "ci_runner":
        raise RuntimeError("SANDBOX_PROVIDER='ci_runner' is forbidden in the FastAPI server.")
    if repository is not None:
        repo = repository
        storage_backend = "postgres" if isinstance(repo, PostgresRunRepository) else "memory"
    else:
        repo, storage_backend = _default_repository(cfg)
    publisher = pr_publisher or _default_pr_publisher(cfg)
    llm_router: StructuredLLMClient | None = router
    sb: SandboxProvider | None = sandbox
    hub = RunEventHub()
    tasks: set[asyncio.Task[None]] = set()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        repo.ensure_schema()
        yield

    app = FastAPI(title="PatchPilot API", version="0.3.0", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.repository = repo
    app.state.event_hub = hub
    app.state.tasks = tasks

    def _require_auth(authorization: str | None = Header(default=None)) -> None:
        token_secret = cfg.patchpilot_api_token
        if token_secret is None or not token_secret.get_secret_value():
            return
        expected = f"Bearer {token_secret.get_secret_value()}"
        if not authorization or not hmac.compare_digest(authorization, expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing bearer token",
            )

    def _persist_and_broadcast(
        loop: asyncio.AbstractEventLoop,
        run_id: str,
        event_type: str,
        payload: dict[str, Any],
    ) -> RunEventRecord:
        event = repo.append_event(run_id, event_type, payload)
        loop.call_soon_threadsafe(hub.publish, event)
        return event

    async def _execute_run(
        run_id: str,
        fixture_dir: Path,
        *,
        hybrid: bool,
        flaky_check: bool = False,
    ) -> None:
        loop = asyncio.get_running_loop()
        repo.update_run(run_id, status=RunStatus.RUNNING)
        _persist_and_broadcast(loop, run_id, "run.started", {"fixture": fixture_dir.name})

        try:
            report, workspace_files = load_fixture(fixture_dir)
            active_router = llm_router or LLMRouter(settings=cfg)
            active_sandbox = sb or _default_sandbox(cfg)
            active_retriever = retriever or _build_default_retriever(cfg, hybrid=hybrid)
            active_tracer = tracer or build_tracer(cfg)
            budget = BudgetConfig.from_settings(cfg)

            def _on_graph_event(ev_type: str, payload: dict[str, Any]) -> None:
                _persist_and_broadcast(loop, run_id, ev_type, payload)

            result = await asyncio.to_thread(
                run_remediation,
                report=report,
                workspace_files=workspace_files,
                router=active_router,
                sandbox=active_sandbox,
                retriever=active_retriever,
                budget=budget,
                on_event=_on_graph_event,
                tracer=active_tracer,
                run_id=run_id,
                flaky_check=flaky_check,
                sandbox_provider=cfg.sandbox_provider,
                network_disabled=True,
            )

            risk_level = result.risk_assessment.level if result.risk_assessment else None
            risk_reasons = result.risk_assessment.reasons if result.risk_assessment else []
            usage_json = [u.model_dump(mode="json") for u in result.usage]
            proof_bundle_json = (
                result.proof_bundle.model_dump(mode="json")
                if result.proof_bundle is not None
                else None
            )

            updated = repo.update_run(
                run_id,
                status=result.status,
                risk_level=risk_level,
                risk_reasons=risk_reasons,
                final_diff=result.final_diff,
                patched_files=result.patched_files,
                proof_bundle_json=proof_bundle_json,
                abort_reason=result.abort_reason,
                usage_json=usage_json,
            )
            assert updated is not None

            final_status = result.status
            pr_url: str | None = None
            if result.status == RunStatus.READY_FOR_PR:
                pr_result = await publisher.open_draft_pr(
                    updated,
                    patched_files=result.patched_files,
                    base_branch=cfg.github_base_branch,
                )
                if not pr_result.dry_run:
                    pr_url = pr_result.pr_url
                    repo.transition_status(
                        run_id,
                        expected_statuses=[RunStatus.READY_FOR_PR],
                        new_status=RunStatus.PR_OPENED,
                        pr_url=pr_url,
                    )
                    final_status = RunStatus.PR_OPENED
                    _persist_and_broadcast(
                        loop,
                        run_id,
                        "pr.opened",
                        {
                            "pr_url": pr_url,
                            "branch": pr_result.branch,
                            "title": pr_result.title,
                            "dry_run": False,
                        },
                    )
                else:
                    _persist_and_broadcast(
                        loop,
                        run_id,
                        "pr.dry_run",
                        {
                            "branch": pr_result.branch,
                            "title": pr_result.title,
                            "dry_run": True,
                            "reason": pr_result.reason,
                        },
                    )

            _persist_and_broadcast(
                loop,
                run_id,
                "run.completed",
                {
                    "status": final_status.value,
                    "steps": result.steps,
                    "patch_attempts": result.patch_attempts,
                    "elapsed_seconds": round(result.elapsed_seconds, 3),
                    "risk_level": risk_level.value if risk_level else None,
                    "audit_severity": (
                        result.audit_verdict.severity if result.audit_verdict else None
                    ),
                    "proof_bundle_sha256": (
                        result.proof_bundle.bundle_sha256 if result.proof_bundle else None
                    ),
                    "pr_url": pr_url,
                    "abort_reason": result.abort_reason,
                },
            )
        except Exception as exc:
            logger.exception("Unhandled error in remediation run %s", run_id)
            repo.update_run(
                run_id,
                status=RunStatus.FAILED,
                abort_reason=f"{type(exc).__name__}: {exc}",
            )
            _persist_and_broadcast(
                loop,
                run_id,
                "run.failed",
                {"status": RunStatus.FAILED.value, "error": f"{type(exc).__name__}: {exc}"},
            )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        active_sandbox = sb or _default_sandbox(cfg)
        return {
            "status": "ok",
            "storage": storage_backend,
            "sandbox_available": active_sandbox.is_available(),
        }

    @app.get("/api/fixtures", response_model=list[FixtureInfo])
    async def list_fixtures() -> list[FixtureInfo]:
        return _list_fixtures(datasets_root)

    @app.post(
        "/api/runs",
        status_code=status.HTTP_202_ACCEPTED,
        response_model=RunRecord,
        dependencies=[Depends(_require_auth)],
    )
    async def create_run(body: CreateRunRequest) -> RunRecord:
        fixture_dir = _resolve_fixture_dir(body.fixture, datasets_root)
        run_id = uuid4().hex
        record = repo.create_run(
            run_id,
            fixture_id=fixture_dir.name,
            status=RunStatus.QUEUED,
            repo_url=body.repo_url,
        )
        task = asyncio.create_task(
            _execute_run(
                run_id,
                fixture_dir,
                hybrid=body.hybrid,
                flaky_check=body.flaky_check,
            )
        )
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        return record

    @app.get("/api/runs", response_model=list[RunSummary])
    async def list_runs(limit: int = Query(default=50, ge=1, le=200)) -> list[RunSummary]:
        return repo.list_runs(limit=limit)

    @app.get("/api/runs/{run_id}", response_model=RunDetailResponse)
    async def get_run(run_id: str) -> RunDetailResponse:
        run = repo.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="Run not found")
        events = repo.list_events(run_id)
        proof_bundle = (
            ProofBundle.model_validate(run.proof_bundle_json)
            if run.proof_bundle_json is not None
            else None
        )
        return RunDetailResponse(run=run, events=events, proof_bundle=proof_bundle)

    @app.get("/api/runs/{run_id}/stream")
    async def stream_run(
        run_id: str,
        after_seq: int = Query(default=0, ge=0),
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> StreamingResponse:
        if repo.get_run(run_id) is None:
            raise HTTPException(status_code=404, detail="Run not found")

        resume_seq = after_seq
        if last_event_id is not None:
            with suppress(ValueError):
                resume_seq = max(resume_seq, int(last_event_id))

        async def event_generator() -> AsyncIterator[str]:
            # Subscribe BEFORE reading persisted rows to prevent missed events.
            queue = hub.subscribe(run_id)
            last_seq = resume_seq
            try:
                for event in repo.list_events(run_id, after_seq=last_seq):
                    last_seq = event.seq
                    yield _format_sse(event)

                current = repo.get_run(run_id)
                if current is None or current.status in TERMINAL_OR_PAUSED_STATUSES:
                    while not queue.empty():
                        queued = queue.get_nowait()
                        if queued.seq > last_seq:
                            last_seq = queued.seq
                            yield _format_sse(queued)
                    return

                while True:
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=_SSE_KEEPALIVE_SECONDS)
                    except TimeoutError:
                        yield ": keepalive\n\n"
                        current = repo.get_run(run_id)
                        if current is None or current.status in TERMINAL_OR_PAUSED_STATUSES:
                            return
                        continue

                    if event.seq <= last_seq:
                        continue
                    last_seq = event.seq
                    yield _format_sse(event)
                    if event.event_type in _SSE_TERMINAL_EVENTS:
                        return
            finally:
                hub.unsubscribe(run_id, queue)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.post(
        "/api/runs/{run_id}/approve",
        response_model=ApproveResponse,
        dependencies=[Depends(_require_auth)],
    )
    async def approve_run(run_id: str, body: DecisionRequest) -> ApproveResponse:
        existing = repo.get_run(run_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Run not found")

        claimed = repo.transition_status(
            run_id,
            expected_statuses=[RunStatus.AWAITING_APPROVAL],
            new_status=RunStatus.APPROVING,
            reviewer_note=body.note or None,
        )
        if claimed is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Run is not awaiting approval",
            )

        try:
            pr_result = await publisher.open_draft_pr(
                claimed,
                patched_files=claimed.patched_files,
                base_branch=cfg.github_base_branch,
            )
        except Exception as exc:
            repo.transition_status(
                run_id,
                expected_statuses=[RunStatus.APPROVING],
                new_status=RunStatus.AWAITING_APPROVAL,
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to open draft PR: {exc}",
            ) from exc

        updated = repo.transition_status(
            run_id,
            expected_statuses=[RunStatus.APPROVING],
            new_status=RunStatus.PR_OPENED,
            pr_url=pr_result.pr_url,
            reviewer_note=body.note or None,
        )
        assert updated is not None

        loop = asyncio.get_running_loop()
        pr_event = "pr.dry_run" if pr_result.dry_run else "pr.opened"
        _persist_and_broadcast(
            loop,
            run_id,
            pr_event,
            {
                "pr_url": pr_result.pr_url,
                "branch": pr_result.branch,
                "title": pr_result.title,
                "dry_run": pr_result.dry_run,
                "reason": pr_result.reason,
            },
        )
        _persist_and_broadcast(
            loop,
            run_id,
            "hitl.approved",
            {
                "status": RunStatus.PR_OPENED.value,
                "pr_url": pr_result.pr_url,
                "dry_run": pr_result.dry_run,
                "reviewer_note": body.note,
            },
        )
        return ApproveResponse(run=updated, pr=pr_result)

    @app.post(
        "/api/runs/{run_id}/reject",
        response_model=RunRecord,
        dependencies=[Depends(_require_auth)],
    )
    async def reject_run(run_id: str, body: DecisionRequest) -> RunRecord:
        existing = repo.get_run(run_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Run not found")

        updated = repo.transition_status(
            run_id,
            expected_statuses=[RunStatus.AWAITING_APPROVAL],
            new_status=RunStatus.REJECTED,
            reviewer_note=body.note or None,
        )
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Run is not awaiting approval",
            )

        loop = asyncio.get_running_loop()
        _persist_and_broadcast(
            loop,
            run_id,
            "hitl.rejected",
            {"status": RunStatus.REJECTED.value, "reviewer_note": body.note},
        )
        return updated

    @app.post("/api/webhooks/github")
    async def github_webhook(
        request: Request,
        x_github_event: str | None = Header(default=None, alias="X-GitHub-Event"),
        x_hub_signature_256: str | None = Header(default=None, alias="X-Hub-Signature-256"),
    ) -> Any:
        secret = cfg.github_webhook_secret
        if secret is None or not secret.get_secret_value():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="GITHUB_WEBHOOK_SECRET is not configured",
            )

        raw_body = await request.body()
        if not _verify_github_signature(secret.get_secret_value(), raw_body, x_hub_signature_256):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid GitHub webhook signature",
            )

        payload: dict[str, Any] = json.loads(raw_body.decode("utf-8"))
        event_name = (x_github_event or "").lower()
        if event_name == "ping":
            return {"accepted": False, "event": "ping", "message": "pong"}

        if event_name not in {"workflow_run", "check_run"}:
            return {"accepted": False, "event": event_name, "reason": "ignored_event"}

        action = str(payload.get("action", "")).lower()
        entity = payload.get(event_name) or {}
        conclusion = str(entity.get("conclusion", "")).lower()
        if action != "completed" or conclusion != "failure":
            return {"accepted": False, "event": event_name, "reason": "not_a_failure"}

        repository_info = payload.get("repository") or {}
        repo_url = repository_info.get("html_url")
        target_name = str(entity.get("name") or f"{event_name}_failure")
        run_id = uuid4().hex
        record = repo.create_run(
            run_id,
            fixture_id=target_name,
            status=RunStatus.QUEUED,
            repo_url=str(repo_url) if repo_url else None,
        )
        loop = asyncio.get_running_loop()
        _persist_and_broadcast(
            loop,
            run_id,
            "webhook.received",
            {
                "event": event_name,
                "action": action,
                "conclusion": conclusion,
                "name": target_name,
                "repo_url": record.repo_url,
            },
        )
        from fastapi.responses import JSONResponse

        return JSONResponse(
            status_code=status.HTTP_202_ACCEPTED,
            content={"accepted": True, "run_id": run_id, "status": record.status.value},
        )

    return app


app = create_app()
