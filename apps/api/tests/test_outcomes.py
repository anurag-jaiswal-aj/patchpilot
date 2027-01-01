from __future__ import annotations

import base64
import os

import httpx
import pytest
from pydantic import SecretStr

from agent.policy import LoadedPolicy, RepoPolicy
from agent.schemas import (
    AuditVerdict,
    LLMUsageRecord,
    ModelTask,
    ReproductionResult,
    RiskAssessment,
    RiskLevel,
    RunStatus,
    VerificationResult,
)
from config import Settings
from db.runs import InMemoryRunRepository
from integrations.proof_bundle import (
    build_proof_bundle,
    derive_public_key_info,
    verify_proof_signature,
)
from main import create_app


@pytest.mark.anyio
async def test_pr_outcomes_sync_and_metrics_aggregation() -> None:
    repo = InMemoryRunRepository()
    seed_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    expected_key_id = derive_public_key_info(seed_b64)["key_id"]

    # Seed 4 runs: 2 verified Python (1 PR opened/merged, 1 PR closed), 1 Node verified, 1 dedup.
    repo.create_run("run-merged", fixture_id="repo/a", status=RunStatus.PR_OPENED, repo_url="https://github.com/org/repo")
    repo.update_run(
        "run-merged",
        pr_url="https://github.com/org/repo/pull/10",
        proof_bundle_json={
            "reproduction": {"language": "python"},
            "budget": {"estimated_cost_usd": 0.002},
        },
    )
    repo.upsert_pr_outcome(
        run_id="run-merged",
        repo="org/repo",
        pr_number=10,
        pr_url="https://github.com/org/repo/pull/10",
        pr_state="OPEN",
        is_draft=True,
        merged=False,
        bot_commit_sha="botsha1",
        head_commit_sha="botsha1",
    )

    repo.create_run("run-closed", fixture_id="repo/b", status=RunStatus.PR_OPENED, repo_url="https://github.com/org/repo")
    repo.update_run(
        "run-closed",
        pr_url="https://github.com/org/repo/pull/11",
        proof_bundle_json={
            "reproduction": {"language": "python"},
            "budget": {"estimated_cost_usd": 0.004},
        },
    )
    repo.upsert_pr_outcome(
        run_id="run-closed",
        repo="org/repo",
        pr_number=11,
        pr_url="https://github.com/org/repo/pull/11",
        pr_state="CLOSED",
        is_draft=False,
        merged=False,
        bot_commit_sha="botsha2",
        head_commit_sha="botsha2",
    )

    repo.create_run("run-node", fixture_id="ts_bug_01", status=RunStatus.READY_FOR_PR)
    repo.update_run(
        "run-node",
        proof_bundle_json={
            "reproduction": {"language": "node"},
            "budget": {"estimated_cost_usd": 0.006},
        },
    )

    repo.create_run("run-dedup", fixture_id="repo/a", status=RunStatus.DEDUPLICATED)

    def _gh_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/org/repo/pulls/10":
            return httpx.Response(
                200,
                json={
                    "state": "closed",
                    "merged": True,
                    "draft": False,
                    "head": {"sha": "humansha999"},
                },
            )
        return httpx.Response(404)

    app = create_app(
        settings=Settings(  # type: ignore[call-arg]
            _env_file=None,
            patchpilot_signing_private_key=SecretStr(seed_b64),
        ),
        repository=repo,
        github_transport=httpx.MockTransport(_gh_handler),
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        sync_resp = await client.post("/api/runs/run-merged/sync-pr")
        assert sync_resp.status_code == 200
        synced = sync_resp.json()
        assert synced["pr_state"] == "MERGED"
        assert synced["merged"] is True
        assert synced["is_draft"] is False
        assert synced["human_edited"] is True
        assert synced["head_commit_sha"] == "humansha999"

        # Run without PR URL -> 400
        bad_sync = await client.post("/api/runs/run-node/sync-pr")
        assert bad_sync.status_code == 400

        metrics_resp = await client.get("/api/metrics/outcomes")
        assert metrics_resp.status_code == 200
        m = metrics_resp.json()
        assert m["total_runs"] == 4
        assert m["verified_runs"] == 3
        assert m["deduplicated_runs"] == 1
        assert m["by_language"] == {"python": 2, "node": 1}
        assert m["avg_estimated_cost_usd"] == 0.004
        assert m["tracked_prs"] == 2
        assert m["merged_prs"] == 1
        assert m["closed_prs"] == 1
        assert m["open_prs"] == 0
        assert m["human_edited_prs"] == 1
        assert m["merge_acceptance_rate"] == 0.5
        assert m["signing_key_id"] == expected_key_id


@pytest.mark.anyio
async def test_action_ingest_auth_validation_and_bulk_pr_sync() -> None:
    seed_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    expected_key_id = derive_public_key_info(seed_b64)["key_id"]
    bundle = build_proof_bundle(
        repro_command=["npx", "--no-install", "vitest", "run"],
        verify_command=["npx", "--no-install", "vitest", "run"],
        reproduction=ReproductionResult(
            reproduced=True,
            exit_code=1,
            matched_exception=True,
            matched_test_id=True,
            stdout="FAIL tests/discount.test.ts",
            stderr="",
            timed_out=False,
            reason="matched AssertionError",
            flaky_checks_passed=2,
            language="node",
            network_disabled=True,
            isolation_mode="linux_netns",
        ),
        verification=VerificationResult(
            passed=True,
            exit_code=0,
            stdout="1 passed",
            stderr="",
            timed_out=False,
        ),
        unified_diff="--- a/src/discount.ts\n+++ b/src/discount.ts\n@@ -1 +1 @@\n-a\n+b\n",
        loaded_policy=LoadedPolicy(
            policy=RepoPolicy(),
            source="defaults",
            policy_sha256="0" * 64,
        ),
        risk_assessment=RiskAssessment(
            level=RiskLevel.LOW,
            reasons=[],
            files_touched=["src/discount.ts"],
            lines_added=1,
            lines_deleted=1,
        ),
        audit_verdict=AuditVerdict(
            approved=True,
            severity="LOW",
            findings=[],
            auditor_provider="mock",
            auditor_model="mock-audit",
        ),
        steps_used=7,
        max_steps=13,
        patch_attempts=1,
        elapsed_seconds=12.345,
        usage=[
            LLMUsageRecord(
                task=ModelTask.PATCH,
                provider="gemini",
                model="gemini-3.5-flash-lite",
                input_tokens=500,
                output_tokens=100,
                attempts=1,
            )
        ],
        sandbox_provider="ci_runner",
        network_disabled=True,
    )

    payload = {
        "run_id": "action_ts_run_01",
        "fixture_id": "org/ts-demo",
        "repo_url": "https://github.com/org/ts-demo",
        "status": "PR_OPENED",
        "risk_level": "LOW",
        "risk_reasons": [],
        "final_diff": "--- a/src/discount.ts\n+++ b/src/discount.ts\n",
        "pr_url": "https://github.com/org/ts-demo/pull/42",
        "bot_commit_sha": "botsha123",
        "usage_json": [],
        "proof_bundle": bundle.model_dump(mode="json"),
    }

    # 1. Fail closed when PATCHPILOT_API_TOKEN is not configured.
    unconfigured_app = create_app(
        settings=Settings(_env_file=None, patchpilot_api_token=None),  # type: ignore[call-arg]
        repository=InMemoryRunRepository(),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=unconfigured_app), base_url="http://test"
    ) as client:
        resp = await client.post("/api/runs/ingest-action", json=payload)
        assert resp.status_code == 401

    # 2. Full auth + tamper checks + signing + bulk PR sync.
    repo = InMemoryRunRepository()

    def _gh_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/org/ts-demo/pulls/42":
            return httpx.Response(
                200,
                json={
                    "state": "closed",
                    "merged": True,
                    "draft": False,
                    "head": {"sha": "humansha456"},
                },
            )
        return httpx.Response(404)

    app = create_app(
        settings=Settings(  # type: ignore[call-arg]
            _env_file=None,
            patchpilot_api_token=SecretStr("secret-ingest-token"),
            patchpilot_signing_private_key=SecretStr(seed_b64),
        ),
        repository=repo,
        github_transport=httpx.MockTransport(_gh_handler),
    )
    auth_headers = {"Authorization": "Bearer secret-ingest-token"}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        assert (await client.post("/api/runs/ingest-action", json=payload)).status_code == 401
        assert (
            await client.post(
                "/api/runs/ingest-action",
                json=payload,
                headers={"Authorization": "Bearer wrong-token"},
            )
        ).status_code == 401

        tampered = {
            **payload,
            "proof_bundle": {**payload["proof_bundle"], "bundle_sha256": "a" * 64},
        }
        assert (
            await client.post("/api/runs/ingest-action", json=tampered, headers=auth_headers)
        ).status_code == 400

        bad_sig_payload = {
            **payload,
            "proof_bundle": {
                **payload["proof_bundle"],
                "signature": {
                    "algorithm": "ed25519",
                    "key_id": "000000000000",
                    "public_key": base64.b64encode(b"\x01" * 32).decode("ascii"),
                    "signature": base64.b64encode(b"\x02" * 64).decode("ascii"),
                    "signed_at": "2027-01-01T00:00:00Z",
                },
            },
        }
        assert (
            await client.post(
                "/api/runs/ingest-action", json=bad_sig_payload, headers=auth_headers
            )
        ).status_code == 400

        ok_resp = await client.post("/api/runs/ingest-action", json=payload, headers=auth_headers)
        assert ok_resp.status_code == 201
        created = ok_resp.json()
        assert created["id"] == "action_ts_run_01"
        assert created["status"] == "PR_OPENED"
        assert created["pr_url"] == "https://github.com/org/ts-demo/pull/42"

        detail_resp = await client.get("/api/runs/action_ts_run_01")
        assert detail_resp.status_code == 200
        stored_bundle_raw = detail_resp.json()["proof_bundle"]
        assert stored_bundle_raw["signature"]["key_id"] == expected_key_id
        from agent.schemas import ProofBundle

        sig_ok, _ = verify_proof_signature(
            ProofBundle.model_validate(stored_bundle_raw),
            expected_public_key_b64=derive_public_key_info(seed_b64)["public_key"],
        )
        assert sig_ok is True

        pre_metrics = (await client.get("/api/metrics/outcomes")).json()
        assert pre_metrics["tracked_prs"] == 1
        assert pre_metrics["open_prs"] == 1
        assert pre_metrics["by_language"]["node"] == 1
        assert pre_metrics["by_language"].get("python", 0) == 0
        assert pre_metrics["signing_key_id"] == expected_key_id

        sync_resp = await client.post("/api/metrics/sync-prs")
        assert sync_resp.status_code == 200
        post_metrics = sync_resp.json()
        assert post_metrics["tracked_prs"] == 1
        assert post_metrics["merged_prs"] == 1
        assert post_metrics["open_prs"] == 0
        assert post_metrics["human_edited_prs"] == 1
        assert post_metrics["merge_acceptance_rate"] == 1.0
