from __future__ import annotations

import base64
import os

import httpx
import pytest
from pydantic import SecretStr

from agent.schemas import RunStatus
from config import Settings
from db.runs import InMemoryRunRepository
from integrations.proof_bundle import derive_public_key_info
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
