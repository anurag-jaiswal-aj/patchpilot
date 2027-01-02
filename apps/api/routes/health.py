from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from integrations.proof_bundle import derive_public_key_info
from routes.deps import AppContext, FixtureInfo, default_sandbox, list_fixtures


def build_health_router(ctx: AppContext) -> APIRouter:
    router = APIRouter()

    @router.get("/health")
    async def health() -> dict[str, Any]:
        active_sandbox = ctx.sandbox or default_sandbox(ctx.cfg)
        return {
            "status": "ok",
            "storage": ctx.storage_backend,
            "sandbox_available": active_sandbox.is_available(),
            "public_byok_enabled": bool(ctx.cfg.allow_public_byok_runs),
        }

    @router.get("/api/public-key")
    async def get_public_key() -> dict[str, Any]:
        secret = ctx.cfg.patchpilot_signing_private_key
        if secret is None or not secret.get_secret_value().strip():
            return {"configured": False}
        info = derive_public_key_info(secret.get_secret_value())
        return {"configured": True, **info}

    @router.get("/api/fixtures", response_model=list[FixtureInfo])
    async def list_fixtures_route() -> list[FixtureInfo]:
        return list_fixtures(ctx.datasets_root)

    return router
