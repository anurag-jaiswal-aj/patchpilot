from __future__ import annotations

import asyncio
import hmac
import json
import logging
import re
import shlex
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from agent.dedup import normalize_repo_key
from agent.graph import BudgetConfig, run_remediation
from agent.languages import detect_language, get_language_adapter
from agent.policy import load_policy_from_workspace
from agent.router import LLMRouter, StructuredLLMClient
from agent.schemas import (
    TERMINAL_OR_PAUSED_STATUSES,
    FailureReport,
    ProofBundle,
    PRResult,
    RiskLevel,
    RunStatus,
)
from agent.workspace import LoadedWorkspace, capture_failure_trace
from cli import load_fixture
from config import REPO_ROOT, Settings
from db.runs import (
    FingerprintCheckResult,
    InMemoryRunRepository,
    OutcomeMetrics,
    PostgresRunRepository,
    PROutcomeRecord,
    RepositoryRateLimiter,
    RunEventRecord,
    RunRecord,
    RunRepository,
    RunSummary,
)
from integrations.github_pr import (
    DryRunPRPublisher,
    GitHubPRPublisher,
    PRPublisher,
    parse_github_pr_url,
)
from integrations.github_repo import (
    RepoFetchError,
    fetch_public_github_repo,
    parse_public_github_repo,
    validate_git_ref,
)
from integrations.proof_bundle import (
    derive_public_key_info,
    sign_proof_bundle,
    verify_proof_bundle,
    verify_proof_signature,
)
from observability.langfuse_tracer import RunTracer, build_tracer
from resilience import SlidingWindowRateLimiter
from retrieval.embeddings import GeminiEmbeddingProvider
from retrieval.hybrid import CodeRetriever, HybridCodeRetriever
from retrieval.store import PgVectorRetrievalStore
from sandbox.base import SandboxPathError, SandboxProvider
from sandbox.docker_impl import validate_relative_path
from sandbox.factory import build_sandbox_provider

logger = logging.getLogger(__name__)

_DATASETS_ROOT = (REPO_ROOT / "evals" / "dataset").resolve()
_SSE_TERMINAL_EVENTS = frozenset({"run.completed", "run.failed", "hitl.approved", "hitl.rejected"})
_SSE_KEEPALIVE_SECONDS = 15.0
_SHELL_META_CHARS = frozenset({";", "|", "&", "`", "$", "<", ">", "\n", "\r", "\x00"})
_SAFE_PYTEST_BOOL_FLAGS = frozenset(
    {
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "-x",
        "--exitfirst",
        "-ra",
        "-s",
        "--no-header",
        "--disable-warnings",
        "--strict-markers",
    }
)
_SAFE_TB_MODES = frozenset({"short", "line", "auto", "no", "long"})
_ALLOWED_CORS_HEADERS = [
    "Authorization",
    "Content-Type",
    "Last-Event-ID",
    "X-Gemini-Api-Key",
    "X-Groq-Api-Key",
]

RepoFetcher = Callable[..., Awaitable[LoadedWorkspace]]


def _scrub_secrets(text: str, secrets: Sequence[str | None]) -> str:
    cleaned = text
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _extract_client_ip(request: Request, *, trust_proxy_headers: bool) -> str:
    if trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for", "")
        hops = [part.strip() for part in forwarded.split(",") if part.strip()]
        if hops:
            return hops[-1]
    return request.client.host if request.client else "unknown"


_NODE_SAFE_FLAGS = frozenset(
    {
        "run",
        "--ci",
        "--no-install",
        "--runInBand",
        "--silent",
        "--verbose",
        "--bail",
        "--no-coverage",
    }
)
_NODE_BIN_COMMANDS = frozenset({"./node_modules/.bin/vitest", "./node_modules/.bin/jest"})


def _validate_node_tokens(tokens: list[str]) -> list[str]:
    if tokens[0] == "npm":
        if tokens in (["npm", "test"], ["npm", "run", "test"]):
            return tokens
        raise ValueError("Only 'npm test' is allowed for npm test commands")

    if tokens[0] == "npx":
        idx = 1
        if idx < len(tokens) and tokens[idx] == "--no-install":
            idx += 1
        if idx >= len(tokens) or tokens[idx] not in {"vitest", "jest"}:
            raise ValueError("Only 'npx [--no-install] vitest|jest ...' commands are allowed")
        rest = tokens[idx + 1 :]
    elif tokens[0] in {"vitest", "jest"}:
        tokens = ["npx", "--no-install", *tokens]
        rest = tokens[3:]
    elif tokens[0] in _NODE_BIN_COMMANDS:
        rest = tokens[1:]
    else:
        raise ValueError("Disallowed Node test command")

    idx = 0
    while idx < len(rest):
        token = rest[idx]
        if token in _NODE_SAFE_FLAGS:
            idx += 1
            continue
        if token in {"--reporter=verbose", "--reporter=basic", "--reporter=dot"}:
            idx += 1
            continue
        if token in {"-t", "--testNamePattern"}:
            if idx + 1 >= len(rest):
                raise ValueError(f"Flag {token} requires an argument")
            idx += 2
            continue
        if token.startswith("-"):
            raise ValueError(f"Disallowed Node test flag: {token!r}")
        try:
            validate_relative_path(token)
        except SandboxPathError as exc:
            raise ValueError(f"Unsafe test path in test_command: {token!r}") from exc
        idx += 1

    return tokens


def validate_test_command(raw: str) -> list[str]:
    text = raw.strip()
    if not text:
        raise ValueError("test_command must not be empty")
    if any(ch in _SHELL_META_CHARS for ch in text):
        raise ValueError("test_command contains disallowed shell characters")
    try:
        tokens = shlex.split(text)
    except ValueError as exc:
        raise ValueError(f"Invalid test_command quoting: {exc}") from exc
    if not tokens:
        raise ValueError("test_command must not be empty")

    if tokens[0] in {"npm", "npx", "vitest", "jest"} or tokens[0] in _NODE_BIN_COMMANDS:
        return _validate_node_tokens(tokens)

    if tokens[0] == "pytest":
        args = tokens[1:]
    elif (
        tokens[0] in {"python", "python3"}
        and len(tokens) >= 3
        and tokens[1] == "-m"
        and tokens[2] == "pytest"
    ):
        args = tokens[3:]
    else:
        raise ValueError(
            "Only 'pytest', 'python -m pytest', 'npx [--no-install] vitest|jest', "
            "or 'npm test' commands are allowed"
        )

    idx = 0
    while idx < len(args):
        token = args[idx]
        if token in _SAFE_PYTEST_BOOL_FLAGS:
            idx += 1
            continue
        if token.startswith("--tb="):
            mode = token.split("=", 1)[1]
            if mode not in _SAFE_TB_MODES:
                raise ValueError(f"Disallowed --tb mode: {mode!r}")
            idx += 1
            continue
        if token.startswith("--maxfail="):
            value = token.split("=", 1)[1]
            if not value.isdigit() or int(value) < 1:
                raise ValueError(f"Invalid --maxfail value: {value!r}")
            idx += 1
            continue
        if token in {"-k", "-m", "--maxfail"}:
            if idx + 1 >= len(args):
                raise ValueError(f"Flag {token} requires an argument")
            val = args[idx + 1]
            if token == "--maxfail" and (not val.isdigit() or int(val) < 1):
                raise ValueError(f"Invalid --maxfail value: {val!r}")
            idx += 2
            continue
        if token.startswith("-"):
            raise ValueError(f"Disallowed pytest flag: {token!r}")

        path_part = token.split("::", 1)[0]
        try:
            validate_relative_path(path_part)
        except SandboxPathError as exc:
            raise ValueError(f"Unsafe test path in test_command: {token!r}") from exc
        idx += 1

    return tokens


validate_pytest_command = validate_test_command


class CreateRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fixture: str | None = None
    repo_url: str | None = None
    ref: str | None = None
    test_command: str | None = None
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


def _default_repository(settings: Settings) -> tuple[RunRepository, str]:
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


_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")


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


def _signing_key_id(settings: Settings) -> str | None:
    secret = settings.patchpilot_signing_private_key
    if secret is not None and secret.get_secret_value().strip():
        return derive_public_key_info(secret.get_secret_value())["key_id"]
    return None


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

    def _configured_api_token() -> str | None:
        token_secret = cfg.patchpilot_api_token
        if token_secret is None:
            return None
        val = token_secret.get_secret_value().strip()
        return val or None

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if cfg.app_env == "production" and _configured_api_token() is None:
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

    app = FastAPI(title="PatchPilot API", version="1.8.0", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=_ALLOWED_CORS_HEADERS,
    )
    app.state.repository = repo
    app.state.event_hub = hub
    app.state.tasks = tasks

    def _require_auth(authorization: str | None = Header(default=None)) -> None:
        token_val = _configured_api_token()
        if token_val is None:
            if cfg.app_env == "production":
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
        *,
        fixture_dir: Path | None = None,
        repo_url: str | None = None,
        ref: str | None = None,
        test_command: list[str] | None = None,
        hybrid: bool = False,
        flaky_check: bool = False,
        force: bool = False,
        byok_gemini_key: str | None = None,
        byok_groq_key: str | None = None,
        is_byok_run: bool = False,
        allow_open_pr: bool = True,
    ) -> None:
        loop = asyncio.get_running_loop()
        secrets_to_scrub = (byok_gemini_key, byok_groq_key)
        target_label = fixture_dir.name if fixture_dir is not None else (repo_url or "unknown")
        repo.update_run(run_id, status=RunStatus.RUNNING)
        _persist_and_broadcast(loop, run_id, "run.started", {"fixture": target_label})

        try:
            key_overrides: dict[str, object] = {}
            if is_byok_run:
                # Hard isolation: NEVER fall back to server LLM keys or GITHUB_TOKEN for BYOK runs.
                key_overrides["gemini_api_key"] = (
                    SecretStr(byok_gemini_key) if byok_gemini_key else None
                )
                key_overrides["groq_api_key"] = (
                    SecretStr(byok_groq_key) if byok_groq_key else None
                )
                key_overrides["github_token"] = None
            else:
                if byok_gemini_key:
                    key_overrides["gemini_api_key"] = SecretStr(byok_gemini_key)
                if byok_groq_key:
                    key_overrides["groq_api_key"] = SecretStr(byok_groq_key)
            run_settings = cfg.model_copy(update=key_overrides) if key_overrides else cfg
            audit_skip_reason = (
                "BYOK run: secondary provider key not supplied; server keys isolated"
                if is_byok_run and not byok_groq_key
                else None
            )

            active_router = llm_router or LLMRouter(settings=run_settings)
            active_sandbox = sb or _default_sandbox(run_settings)
            active_retriever = retriever or _build_default_retriever(run_settings, hybrid=hybrid)
            active_tracer = tracer or build_tracer(run_settings)
            budget = BudgetConfig.from_settings(run_settings)

            effective_verify_command: list[str] | None = test_command
            if fixture_dir is not None:
                report, workspace_files = load_fixture(fixture_dir)
                if test_command is not None:
                    report = report.model_copy(update={"test_command": test_command})
            else:
                assert repo_url is not None
                loaded_ws = await fetcher(repo_url, ref=ref)
                workspace_files = loaded_ws.files
                if test_command is not None:
                    effective_cmd = test_command
                else:
                    detected = detect_language(workspace_files)
                    effective_cmd = get_language_adapter(detected).default_test_command(
                        workspace_files
                    )
                effective_verify_command = effective_cmd
                captured, _cap_res = await asyncio.to_thread(
                    capture_failure_trace,
                    workspace_files,
                    effective_cmd,
                    active_sandbox,
                    timeout_seconds=run_settings.sandbox_timeout_seconds,
                )
                if captured is None:
                    abort_msg = "Test command passed; no failing tests to remediate."
                    repo.update_run(
                        run_id,
                        status=RunStatus.NO_FAILURE,
                        abort_reason=abort_msg,
                    )
                    _persist_and_broadcast(
                        loop,
                        run_id,
                        "run.completed",
                        {
                            "status": RunStatus.NO_FAILURE.value,
                            "steps": 0,
                            "patch_attempts": 0,
                            "elapsed_seconds": 0.0,
                            "risk_level": None,
                            "audit_severity": None,
                            "proof_bundle_sha256": None,
                            "pr_url": None,
                            "abort_reason": abort_msg,
                        },
                    )
                    return
                report = FailureReport(
                    fixture_id=loaded_ws.repo_id,
                    raw_trace=captured,
                    test_command=effective_cmd,
                )

            def _on_graph_event(ev_type: str, payload: dict[str, Any]) -> None:
                _persist_and_broadcast(loop, run_id, ev_type, payload)

            effective_repo_key = normalize_repo_key(repo_url or report.fixture_id)

            def _dedup_check(
                fp: str,
                rk: str,
                cmd_text: str,
                rid: str,
                win_min: int,
                is_forced: bool,
            ) -> FingerprintCheckResult:
                return repo.check_and_record_fingerprint(
                    fp,
                    repo_key=rk,
                    test_command=cmd_text,
                    run_id=rid,
                    window_minutes=win_min,
                    force=is_forced,
                )

            def _recent_pr_count(rk: str) -> int:
                return repo.count_recent_prs(rk, hours=24)

            signing_key_val = (
                run_settings.patchpilot_signing_private_key.get_secret_value()
                if run_settings.patchpilot_signing_private_key
                else None
            )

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
                sandbox_provider=run_settings.sandbox_provider,
                network_disabled=(run_settings.sandbox_provider != "ci_runner"),
                verify_command=effective_verify_command,
                signing_private_key=signing_key_val,
                audit_skip_reason=audit_skip_reason,
                dedup_check=_dedup_check,
                recent_pr_count_fn=_recent_pr_count,
                force=force,
                repo_key=effective_repo_key,
            )

            risk_level = result.risk_assessment.level if result.risk_assessment else None
            risk_reasons = [
                _scrub_secrets(r, secrets_to_scrub)
                for r in (result.risk_assessment.reasons if result.risk_assessment else [])
            ]
            abort_reason = (
                _scrub_secrets(result.abort_reason, secrets_to_scrub)
                if result.abort_reason
                else None
            )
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
                abort_reason=abort_reason,
                usage_json=usage_json,
            )
            assert updated is not None

            final_status = result.status
            pr_url: str | None = None
            if result.status == RunStatus.READY_FOR_PR:
                if not allow_open_pr:
                    _persist_and_broadcast(
                        loop,
                        run_id,
                        "pr.skipped_byok",
                        {
                            "reason": (
                                "Unauthenticated BYOK runs cannot open Pull Requests "
                                "using host GitHub credentials."
                            )
                        },
                    )
                else:
                    loaded_policy = load_policy_from_workspace(workspace_files)
                    recent_prs = repo.count_recent_prs(effective_repo_key, hours=24)
                    pr_limit = loaded_policy.policy.max_prs_per_day
                    if recent_prs >= pr_limit:
                        cb_reason = (
                            f"PR circuit breaker tripped: {recent_prs}/{pr_limit} "
                            "automated PRs in last 24h"
                        )
                        updated_reasons = [*risk_reasons, cb_reason]
                        repo.update_run(
                            run_id,
                            status=RunStatus.AWAITING_APPROVAL,
                            risk_level=RiskLevel.HIGH,
                            risk_reasons=updated_reasons,
                        )
                        final_status = RunStatus.AWAITING_APPROVAL
                        risk_level = RiskLevel.HIGH
                        _persist_and_broadcast(
                            loop,
                            run_id,
                            "pr.circuit_breaker",
                            {
                                "repo_key": effective_repo_key,
                                "recent_prs": recent_prs,
                                "limit": pr_limit,
                                "reason": cb_reason,
                            },
                        )
                    else:
                        pr_result = await publisher.open_draft_pr(
                            updated,
                            patched_files=result.patched_files,
                            base_branch=run_settings.github_base_branch,
                        )
                        if not pr_result.dry_run:
                            pr_url = pr_result.pr_url
                            repo.record_pr_opened(
                                effective_repo_key,
                                run_id=run_id,
                                pr_url=pr_url,
                            )
                            if pr_url:
                                try:
                                    pr_owner, pr_repo, pr_num = parse_github_pr_url(pr_url)
                                    repo.upsert_pr_outcome(
                                        run_id=run_id,
                                        repo=f"{pr_owner}/{pr_repo}",
                                        pr_number=pr_num,
                                        pr_url=pr_url,
                                        pr_state="OPEN",
                                        is_draft=True,
                                        merged=False,
                                        bot_commit_sha=pr_result.bot_commit_sha,
                                        head_commit_sha=pr_result.bot_commit_sha,
                                    )
                                except ValueError:
                                    pass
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
                    "abort_reason": abort_reason,
                },
            )
        except Exception as exc:
            safe_error = _scrub_secrets(f"{type(exc).__name__}: {exc}", secrets_to_scrub)
            logger.error("Unhandled error in remediation run %s: %s", run_id, safe_error)
            repo.update_run(
                run_id,
                status=RunStatus.FAILED,
                abort_reason=safe_error,
            )
            _persist_and_broadcast(
                loop,
                run_id,
                "run.failed",
                {"status": RunStatus.FAILED.value, "error": safe_error},
            )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        active_sandbox = sb or _default_sandbox(cfg)
        return {
            "status": "ok",
            "storage": storage_backend,
            "sandbox_available": active_sandbox.is_available(),
            "public_byok_enabled": bool(cfg.allow_public_byok_runs),
        }

    @app.get("/api/public-key")
    async def get_public_key() -> dict[str, Any]:
        secret = cfg.patchpilot_signing_private_key
        if secret is None or not secret.get_secret_value().strip():
            return {"configured": False}
        info = derive_public_key_info(secret.get_secret_value())
        return {"configured": True, **info}

    def _github_headers() -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "PatchPilot/1.7",
        }
        if cfg.github_token and cfg.github_token.get_secret_value():
            headers["Authorization"] = f"Bearer {cfg.github_token.get_secret_value()}"
        return headers

    async def _sync_single_pr(
        client: httpx.AsyncClient,
        *,
        run_id: str,
        pr_url: str,
    ) -> PROutcomeRecord:
        owner, pr_repo, pr_number = parse_github_pr_url(pr_url)
        resp = await client.get(f"/repos/{owner}/{pr_repo}/pulls/{pr_number}")
        resp.raise_for_status()
        data = resp.json()

        merged = bool(data.get("merged", False))
        raw_state = str(data.get("state", "open")).upper()
        pr_state = "MERGED" if merged else raw_state
        is_draft = bool(data.get("draft", False))
        head_obj = data.get("head")
        head_sha = (
            str(head_obj["sha"])
            if isinstance(head_obj, dict) and head_obj.get("sha")
            else None
        )
        existing = repo.get_pr_outcome(run_id)
        bot_sha = existing.bot_commit_sha if existing else None
        human_edited = bool(bot_sha and head_sha and head_sha != bot_sha)

        return repo.upsert_pr_outcome(
            run_id=run_id,
            repo=f"{owner}/{pr_repo}",
            pr_number=pr_number,
            pr_url=pr_url,
            pr_state=pr_state,
            is_draft=is_draft,
            merged=merged,
            human_edited=human_edited,
            bot_commit_sha=bot_sha,
            head_commit_sha=head_sha,
        )

    @app.get("/api/metrics/outcomes", response_model=OutcomeMetrics)
    async def get_outcome_metrics() -> OutcomeMetrics:
        metrics = repo.get_outcome_metrics()
        return metrics.model_copy(update={"signing_key_id": _signing_key_id(cfg)})

    @app.post("/api/metrics/sync-prs", response_model=OutcomeMetrics)
    async def sync_all_prs(request: Request) -> OutcomeMetrics:
        client_ip = _extract_client_ip(request, trust_proxy_headers=cfg.trust_proxy_headers)
        if not sync_limiter.allow(client_ip):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="PR sync rate limit exceeded (10/min)",
            )
        tracked = repo.list_pr_outcomes(limit=10)
        if tracked:
            async with httpx.AsyncClient(
                base_url="https://api.github.com",
                headers=_github_headers(),
                transport=github_transport,
                timeout=10.0,
            ) as client:
                for item in tracked:
                    try:
                        await _sync_single_pr(client, run_id=item.run_id, pr_url=item.pr_url)
                    except (httpx.HTTPError, ValueError) as exc:
                        logger.warning(
                            "Bulk PR sync skipped run_id=%s (%s)", item.run_id, exc
                        )
        metrics = repo.get_outcome_metrics()
        return metrics.model_copy(update={"signing_key_id": _signing_key_id(cfg)})

    @app.post(
        "/api/runs/ingest-action",
        status_code=status.HTTP_201_CREATED,
        response_model=RunRecord,
    )
    async def ingest_action_run(
        body: ActionIngestRequest,
        authorization: str | None = Header(default=None),
    ) -> RunRecord:
        token_secret = cfg.patchpilot_api_token
        if token_secret is None or not token_secret.get_secret_value():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="PATCHPILOT_API_TOKEN must be configured for action ingest",
            )
        expected = f"Bearer {token_secret.get_secret_value()}"
        if not authorization or not hmac.compare_digest(authorization, expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing bearer token",
            )

        bundle = body.proof_bundle
        if not verify_proof_bundle(bundle):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or tampered ProofBundle SHA-256 hash",
            )
        if bundle.signature is not None:
            expected_pub: str | None = None
            if (
                cfg.patchpilot_signing_private_key is not None
                and cfg.patchpilot_signing_private_key.get_secret_value().strip()
            ):
                expected_pub = derive_public_key_info(
                    cfg.patchpilot_signing_private_key.get_secret_value()
                )["public_key"]
            sig_ok, sig_reason = verify_proof_signature(
                bundle,
                expected_public_key_b64=expected_pub,
            )
            if not sig_ok:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid ProofBundle signature: {sig_reason}",
                )
        elif (
            cfg.patchpilot_signing_private_key is not None
            and cfg.patchpilot_signing_private_key.get_secret_value().strip()
        ):
            bundle = sign_proof_bundle(
                bundle, cfg.patchpilot_signing_private_key.get_secret_value()
            )

        run_id = body.run_id.strip() if body.run_id else uuid4().hex
        if not _SAFE_RUN_ID_RE.match(run_id):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid run_id format",
            )

        parsed_pr: tuple[str, str, int] | None = None
        if body.pr_url and body.pr_url.strip():
            try:
                parsed_pr = parse_github_pr_url(body.pr_url.strip())
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
                ) from exc

        existing = repo.get_run(run_id)
        if existing is None:
            repo.create_run(
                run_id,
                fixture_id=body.fixture_id,
                status=body.status,
                repo_url=body.repo_url,
            )
        updated = repo.update_run(
            run_id,
            status=body.status,
            risk_level=body.risk_level,
            risk_reasons=body.risk_reasons,
            final_diff=body.final_diff,
            pr_url=body.pr_url.strip() if body.pr_url and body.pr_url.strip() else None,
            usage_json=body.usage_json,
            proof_bundle_json=bundle.model_dump(mode="json"),
        )
        if parsed_pr is not None and body.pr_url:
            owner, pr_repo, pr_number = parsed_pr
            repo.upsert_pr_outcome(
                run_id=run_id,
                repo=f"{owner}/{pr_repo}",
                pr_number=pr_number,
                pr_url=body.pr_url.strip(),
                pr_state="OPEN",
                is_draft=True,
                merged=False,
                bot_commit_sha=body.bot_commit_sha,
                head_commit_sha=body.bot_commit_sha,
            )
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to persist ingested run",
            )
        return updated

    @app.post("/api/runs/{run_id}/sync-pr", response_model=PROutcomeRecord)
    async def sync_run_pr(run_id: str) -> PROutcomeRecord:
        run = repo.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="Run not found")
        if not run.pr_url:
            raise HTTPException(status_code=400, detail="Run has no GitHub PR URL to sync")
        try:
            parse_github_pr_url(run.pr_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        try:
            async with httpx.AsyncClient(
                base_url="https://api.github.com",
                headers=_github_headers(),
                transport=github_transport,
                timeout=10.0,
            ) as client:
                return await _sync_single_pr(client, run_id=run_id, pr_url=run.pr_url)
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"GitHub PR sync failed: {exc}",
            ) from exc

    @app.get("/api/fixtures", response_model=list[FixtureInfo])
    async def list_fixtures() -> list[FixtureInfo]:
        return _list_fixtures(datasets_root)

    @app.post(
        "/api/runs",
        status_code=status.HTTP_202_ACCEPTED,
        response_model=RunRecord,
    )
    async def create_run(
        body: CreateRunRequest,
        request: Request,
        authorization: str | None = Header(default=None),
        x_gemini_api_key: str | None = Header(default=None, alias="X-Gemini-Api-Key"),
        x_groq_api_key: str | None = Header(default=None, alias="X-Groq-Api-Key"),
    ) -> RunRecord:
        byok_gemini = (x_gemini_api_key or "").strip() or None
        byok_groq = (x_groq_api_key or "").strip() or None

        token_val = _configured_api_token()
        is_byok_run = False
        allow_open_pr = body.open_pr is not False
        if token_val is None and cfg.app_env == "production":
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Server auth misconfigured: PATCHPILOT_API_TOKEN is required in production",
            )
        if token_val is not None:
            expected = f"Bearer {token_val}"
            is_bearer_ok = authorization is not None and hmac.compare_digest(
                authorization, expected
            )
            if not is_bearer_ok:
                if not cfg.allow_public_byok_runs:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Invalid or missing bearer token",
                    )
                if not byok_gemini:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Provide a valid bearer token or X-Gemini-Api-Key header",
                    )
                if body.open_pr is True:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=(
                            "Unauthenticated BYOK runs cannot open Pull Requests "
                            "using host GitHub credentials"
                        ),
                    )
                client_ip = _extract_client_ip(
                    request, trust_proxy_headers=cfg.trust_proxy_headers
                )
                if not byok_limiter.allow(client_ip):
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail=(
                            "Public BYOK rate limit exceeded "
                            f"({cfg.public_byok_rate_limit_per_hour}/hour)"
                        ),
                    )
                is_byok_run = True
                allow_open_pr = False
        elif byok_gemini is not None:
            # Defense-in-depth: even in dev with no server token, treat explicit BYOK as isolated.
            is_byok_run = True
            allow_open_pr = False

        has_fixture = bool(body.fixture and body.fixture.strip())
        has_repo = bool(body.repo_url and body.repo_url.strip())
        if has_fixture == has_repo:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Specify exactly one of 'fixture' or 'repo_url'",
            )

        validated_cmd: list[str] | None = None
        if body.test_command is not None and body.test_command.strip():
            try:
                validated_cmd = validate_test_command(body.test_command)
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)
                ) from exc

        fixture_dir: Path | None = None
        repo_url: str | None = None
        validated_ref: str | None = None
        fixture_id: str

        if has_fixture:
            assert body.fixture is not None
            fixture_dir = _resolve_fixture_dir(body.fixture, datasets_root)
            fixture_id = fixture_dir.name
            effective_flaky_check = (
                bool(body.flaky_check) if body.flaky_check is not None else False
            )
        else:
            assert body.repo_url is not None
            try:
                owner, repo_name = parse_public_github_repo(body.repo_url)
                if body.ref and body.ref.strip():
                    validated_ref = validate_git_ref(body.ref)
            except RepoFetchError as exc:
                raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
            repo_url = f"https://github.com/{owner}/{repo_name}"
            fixture_id = f"{owner}/{repo_name}"
            effective_flaky_check = True if body.flaky_check is None else bool(body.flaky_check)

        run_id = uuid4().hex
        record = repo.create_run(
            run_id,
            fixture_id=fixture_id,
            status=RunStatus.QUEUED,
            repo_url=repo_url,
        )
        task = asyncio.create_task(
            _execute_run(
                run_id,
                fixture_dir=fixture_dir,
                repo_url=repo_url,
                ref=validated_ref,
                test_command=validated_cmd,
                hybrid=body.hybrid,
                flaky_check=effective_flaky_check,
                force=body.force,
                byok_gemini_key=byok_gemini,
                byok_groq_key=byok_groq,
                is_byok_run=is_byok_run,
                allow_open_pr=allow_open_pr,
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
        if not pr_result.dry_run:
            repo_key = normalize_repo_key(updated.repo_url or updated.fixture_id)
            repo.record_pr_opened(repo_key, run_id=run_id, pr_url=pr_result.pr_url)
            if pr_result.pr_url:
                try:
                    pr_owner, pr_repo, pr_num = parse_github_pr_url(pr_result.pr_url)
                    repo.upsert_pr_outcome(
                        run_id=run_id,
                        repo=f"{pr_owner}/{pr_repo}",
                        pr_number=pr_num,
                        pr_url=pr_result.pr_url,
                        pr_state="OPEN",
                        is_draft=True,
                        merged=False,
                        bot_commit_sha=pr_result.bot_commit_sha,
                        head_commit_sha=pr_result.bot_commit_sha,
                    )
                except ValueError:
                    pass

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

    return app


app = create_app()
