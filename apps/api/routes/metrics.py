from __future__ import annotations

import hmac
import logging
from uuid import uuid4

import httpx
from fastapi import APIRouter, Header, HTTPException, Request, status

from db.runs import OutcomeMetrics, PROutcomeRecord, RunRecord
from integrations.github_pr import parse_github_pr_url
from integrations.proof_bundle import (
    derive_public_key_info,
    sign_proof_bundle,
    verify_proof_bundle,
    verify_proof_signature,
)
from routes.deps import (
    SAFE_RUN_ID_RE,
    ActionIngestRequest,
    AppContext,
    extract_client_ip,
    signing_key_id,
)

logger = logging.getLogger(__name__)


def build_metrics_router(ctx: AppContext) -> APIRouter:
    router = APIRouter()

    def _github_headers() -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "PatchPilot/2.0",
        }
        if ctx.cfg.github_token and ctx.cfg.github_token.get_secret_value():
            headers["Authorization"] = f"Bearer {ctx.cfg.github_token.get_secret_value()}"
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
        existing = ctx.repo.get_pr_outcome(run_id)
        bot_sha = existing.bot_commit_sha if existing else None
        human_edited = bool(bot_sha and head_sha and head_sha != bot_sha)

        return ctx.repo.upsert_pr_outcome(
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

    @router.get("/api/metrics/outcomes", response_model=OutcomeMetrics)
    async def get_outcome_metrics() -> OutcomeMetrics:
        metrics = ctx.repo.get_outcome_metrics()
        return metrics.model_copy(update={"signing_key_id": signing_key_id(ctx.cfg)})

    @router.post("/api/metrics/sync-prs", response_model=OutcomeMetrics)
    async def sync_all_prs(request: Request) -> OutcomeMetrics:
        client_ip = extract_client_ip(request, trust_proxy_headers=ctx.cfg.trust_proxy_headers)
        if not ctx.sync_limiter.allow(client_ip):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="PR sync rate limit exceeded (10/min)",
            )
        tracked = ctx.repo.list_pr_outcomes(limit=10)
        if tracked:
            async with httpx.AsyncClient(
                base_url="https://api.github.com",
                headers=_github_headers(),
                transport=ctx.github_transport,
                timeout=10.0,
            ) as client:
                for item in tracked:
                    try:
                        await _sync_single_pr(client, run_id=item.run_id, pr_url=item.pr_url)
                    except (httpx.HTTPError, ValueError) as exc:
                        logger.warning(
                            "Bulk PR sync skipped run_id=%s (%s)", item.run_id, exc
                        )
        metrics = ctx.repo.get_outcome_metrics()
        return metrics.model_copy(update={"signing_key_id": signing_key_id(ctx.cfg)})

    @router.post(
        "/api/runs/ingest-action",
        status_code=status.HTTP_201_CREATED,
        response_model=RunRecord,
    )
    async def ingest_action_run(
        body: ActionIngestRequest,
        authorization: str | None = Header(default=None),
    ) -> RunRecord:
        token_secret = ctx.cfg.patchpilot_api_token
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
                ctx.cfg.patchpilot_signing_private_key is not None
                and ctx.cfg.patchpilot_signing_private_key.get_secret_value().strip()
            ):
                expected_pub = derive_public_key_info(
                    ctx.cfg.patchpilot_signing_private_key.get_secret_value()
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
            ctx.cfg.patchpilot_signing_private_key is not None
            and ctx.cfg.patchpilot_signing_private_key.get_secret_value().strip()
        ):
            bundle = sign_proof_bundle(
                bundle, ctx.cfg.patchpilot_signing_private_key.get_secret_value()
            )

        run_id = body.run_id.strip() if body.run_id else uuid4().hex
        if not SAFE_RUN_ID_RE.match(run_id):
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

        existing = ctx.repo.get_run(run_id)
        if existing is None:
            ctx.repo.create_run(
                run_id,
                fixture_id=body.fixture_id,
                status=body.status,
                repo_url=body.repo_url,
            )
        updated = ctx.repo.update_run(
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
            ctx.repo.upsert_pr_outcome(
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

    @router.post("/api/runs/{run_id}/sync-pr", response_model=PROutcomeRecord)
    async def sync_run_pr(run_id: str) -> PROutcomeRecord:
        run = ctx.repo.get_run(run_id)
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
                transport=ctx.github_transport,
                timeout=10.0,
            ) as client:
                return await _sync_single_pr(client, run_id=run_id, pr_url=run.pr_url)
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"GitHub PR sync failed: {exc}",
            ) from exc

    return router
