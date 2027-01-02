from __future__ import annotations

import asyncio
import hmac
from collections.abc import AsyncIterator
from contextlib import suppress
from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse

from agent.dedup import normalize_repo_key
from agent.languages import validate_test_command
from agent.schemas import TERMINAL_OR_PAUSED_STATUSES, ProofBundle, RunStatus
from db.runs import RunRecord, RunSummary
from integrations.github_pr import parse_github_pr_url
from integrations.github_repo import (
    RepoFetchError,
    parse_public_github_repo,
    validate_git_ref,
)
from routes.deps import (
    SSE_KEEPALIVE_SECONDS,
    SSE_TERMINAL_EVENTS,
    AppContext,
    ApproveResponse,
    CreateRunRequest,
    DecisionRequest,
    RunDetailResponse,
    extract_client_ip,
    format_sse,
    make_require_auth,
    resolve_fixture_dir,
)
from routes.executor import execute_run


def build_runs_router(ctx: AppContext) -> APIRouter:
    router = APIRouter()
    require_auth = make_require_auth(ctx)

    @router.post(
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

        token_val = ctx.configured_api_token()
        is_byok_run = False
        allow_open_pr = body.open_pr is not False
        if token_val is None and ctx.cfg.app_env == "production":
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
                if not ctx.cfg.allow_public_byok_runs:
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
                client_ip = extract_client_ip(
                    request, trust_proxy_headers=ctx.cfg.trust_proxy_headers
                )
                if not ctx.byok_limiter.allow(client_ip):
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail=(
                            "Public BYOK rate limit exceeded "
                            f"({ctx.cfg.public_byok_rate_limit_per_hour}/hour)"
                        ),
                    )
                is_byok_run = True
                allow_open_pr = False
        elif byok_gemini is not None:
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

        validated_reg_cmd: list[str] | None = None
        if body.regression_command is not None and body.regression_command.strip():
            try:
                validated_reg_cmd = validate_test_command(body.regression_command)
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
            fixture_dir = resolve_fixture_dir(body.fixture, ctx.datasets_root)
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
        record = ctx.repo.create_run(
            run_id,
            fixture_id=fixture_id,
            status=RunStatus.QUEUED,
            repo_url=repo_url,
        )
        task = asyncio.create_task(
            execute_run(
                ctx,
                run_id,
                fixture_dir=fixture_dir,
                repo_url=repo_url,
                ref=validated_ref,
                test_command=validated_cmd,
                regression_command=validated_reg_cmd,
                hybrid=body.hybrid,
                flaky_check=effective_flaky_check,
                force=body.force,
                byok_gemini_key=byok_gemini,
                byok_groq_key=byok_groq,
                is_byok_run=is_byok_run,
                allow_open_pr=allow_open_pr,
            )
        )
        ctx.tasks.add(task)
        task.add_done_callback(ctx.tasks.discard)
        return record

    @router.get("/api/runs", response_model=list[RunSummary])
    async def list_runs(limit: int = Query(default=50, ge=1, le=200)) -> list[RunSummary]:
        return ctx.repo.list_runs(limit=limit)

    @router.get("/api/runs/{run_id}", response_model=RunDetailResponse)
    async def get_run(run_id: str) -> RunDetailResponse:
        run = ctx.repo.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="Run not found")
        events = ctx.repo.list_events(run_id)
        proof_bundle = (
            ProofBundle.model_validate(run.proof_bundle_json)
            if run.proof_bundle_json is not None
            else None
        )
        return RunDetailResponse(run=run, events=events, proof_bundle=proof_bundle)

    @router.get("/api/runs/{run_id}/stream")
    async def stream_run(
        run_id: str,
        after_seq: int = Query(default=0, ge=0),
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> StreamingResponse:
        if ctx.repo.get_run(run_id) is None:
            raise HTTPException(status_code=404, detail="Run not found")

        resume_seq = after_seq
        if last_event_id is not None:
            with suppress(ValueError):
                resume_seq = max(resume_seq, int(last_event_id))

        async def event_generator() -> AsyncIterator[str]:
            # Subscribe BEFORE reading persisted rows to prevent missed events.
            queue = ctx.hub.subscribe(run_id)
            last_seq = resume_seq
            try:
                for event in ctx.repo.list_events(run_id, after_seq=last_seq):
                    last_seq = event.seq
                    yield format_sse(event)

                current = ctx.repo.get_run(run_id)
                if current is None or current.status in TERMINAL_OR_PAUSED_STATUSES:
                    while not queue.empty():
                        queued = queue.get_nowait()
                        if queued.seq > last_seq:
                            last_seq = queued.seq
                            yield format_sse(queued)
                    return

                while True:
                    try:
                        event = await asyncio.wait_for(
                            queue.get(), timeout=SSE_KEEPALIVE_SECONDS
                        )
                    except TimeoutError:
                        yield ": keepalive\n\n"
                        current = ctx.repo.get_run(run_id)
                        if current is None or current.status in TERMINAL_OR_PAUSED_STATUSES:
                            return
                        continue

                    if event.seq <= last_seq:
                        continue
                    last_seq = event.seq
                    yield format_sse(event)
                    if event.event_type in SSE_TERMINAL_EVENTS:
                        return
            finally:
                ctx.hub.unsubscribe(run_id, queue)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @router.post(
        "/api/runs/{run_id}/approve",
        response_model=ApproveResponse,
        dependencies=[Depends(require_auth)],
    )
    async def approve_run(run_id: str, body: DecisionRequest) -> ApproveResponse:
        existing = ctx.repo.get_run(run_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Run not found")

        claimed = ctx.repo.transition_status(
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
            pr_result = await ctx.publisher.open_draft_pr(
                claimed,
                patched_files=claimed.patched_files,
                base_branch=ctx.cfg.github_base_branch,
            )
        except Exception as exc:
            ctx.repo.transition_status(
                run_id,
                expected_statuses=[RunStatus.APPROVING],
                new_status=RunStatus.AWAITING_APPROVAL,
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to open draft PR: {exc}",
            ) from exc

        updated = ctx.repo.transition_status(
            run_id,
            expected_statuses=[RunStatus.APPROVING],
            new_status=RunStatus.PR_OPENED,
            pr_url=pr_result.pr_url,
            reviewer_note=body.note or None,
        )
        assert updated is not None
        if not pr_result.dry_run:
            repo_key = normalize_repo_key(updated.repo_url or updated.fixture_id)
            ctx.repo.record_pr_opened(repo_key, run_id=run_id, pr_url=pr_result.pr_url)
            if pr_result.pr_url:
                try:
                    pr_owner, pr_repo, pr_num = parse_github_pr_url(pr_result.pr_url)
                    ctx.repo.upsert_pr_outcome(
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
        ctx.persist_and_broadcast(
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
        ctx.persist_and_broadcast(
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

    @router.post(
        "/api/runs/{run_id}/reject",
        response_model=RunRecord,
        dependencies=[Depends(require_auth)],
    )
    async def reject_run(run_id: str, body: DecisionRequest) -> RunRecord:
        existing = ctx.repo.get_run(run_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Run not found")

        updated = ctx.repo.transition_status(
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
        ctx.persist_and_broadcast(
            loop,
            run_id,
            "hitl.rejected",
            {"status": RunStatus.REJECTED.value, "reviewer_note": body.note},
        )
        return updated

    return router
