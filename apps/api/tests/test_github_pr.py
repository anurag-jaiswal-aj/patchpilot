from __future__ import annotations

import base64
import json
from datetime import UTC, datetime

import httpx
import pytest

from agent.policy import load_policy_from_workspace
from agent.risk_gate import assess_patch_risk
from agent.schemas import (
    AuditVerdict,
    ReproductionResult,
    RiskLevel,
    RunStatus,
    VerificationResult,
)
from db.runs import RunRecord
from integrations.github_pr import DryRunPRPublisher, GitHubPRPublisher, parse_github_repo
from integrations.proof_bundle import build_proof_bundle


def _sample_run(
    repo_url: str | None = "https://github.com/acme/demo-repo",
    *,
    with_proof_bundle: bool = False,
) -> RunRecord:
    now = datetime.now(UTC)
    diff = "--- a/src/billing.py\n+++ b/src/billing.py\n-a\n+b\n"
    proof_json = None
    if with_proof_bundle:
        loaded = load_policy_from_workspace({})
        risk = assess_patch_risk(diff, ["src/billing.py"], policy=loaded.policy)
        bundle = build_proof_bundle(
            repro_command=["pytest", "-q", "tests/test_billing.py::test_total"],
            verify_command=["pytest", "-q"],
            reproduction=ReproductionResult(
                reproduced=True,
                exit_code=1,
                matched_exception=True,
                matched_test_id=True,
                stdout="FAILED",
                stderr="",
                timed_out=False,
                reason="ok",
                flaky_checks_passed=2,
            ),
            verification=VerificationResult(
                passed=True,
                exit_code=0,
                stdout="1 passed",
                stderr="",
                timed_out=False,
            ),
            unified_diff=diff,
            loaded_policy=loaded,
            risk_assessment=risk,
            audit_verdict=AuditVerdict(
                approved=True,
                severity="LOW",
                findings=[],
                auditor_provider="groq",
                auditor_model="openai/gpt-oss-120b",
            ),
            steps_used=7,
            max_steps=11,
            patch_attempts=1,
            elapsed_seconds=3.5,
            usage=[],
        )
        proof_json = bundle.model_dump(mode="json")
    return RunRecord(
        id="abcdef1234567890",
        status=RunStatus.READY_FOR_PR,
        fixture_id="sample_bug_01",
        repo_url=repo_url,
        risk_level=RiskLevel.LOW,
        risk_reasons=[],
        final_diff=diff,
        patched_files={"src/billing.py": "def total() -> int:\n    return 1\n"},
        proof_bundle_json=proof_json,
        created_at=now,
        updated_at=now,
    )


def test_parse_github_repo_variants() -> None:
    assert parse_github_repo("https://github.com/acme/repo") == ("acme", "repo")
    assert parse_github_repo("https://github.com/acme/repo.git") == ("acme", "repo")
    assert parse_github_repo("acme/repo") == ("acme", "repo")
    with pytest.raises(ValueError):
        parse_github_repo("https://gitlab.com/acme/repo")
    with pytest.raises(ValueError):
        parse_github_repo("not-a-repo")


@pytest.mark.anyio
async def test_dry_run_publisher() -> None:
    run = _sample_run(repo_url=None, with_proof_bundle=True)
    result = await DryRunPRPublisher().open_draft_pr(run, patched_files=run.patched_files)
    assert result.dry_run is True
    assert result.pr_url is None
    assert result.branch == "patchpilot/abcdef12"
    assert "sample_bug_01" in result.body
    assert "### Proof-Carrying PR Card" in result.body
    assert run.proof_bundle_json is not None
    assert str(run.proof_bundle_json["bundle_sha256"]) in result.body


@pytest.mark.anyio
async def test_github_pr_publisher_creates_branch_commits_and_opens_draft_pr() -> None:
    requests_seen: list[tuple[str, str, dict[str, object] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        requests_seen.append((request.method, request.url.path, body))
        if request.method == "GET" and request.url.path.endswith("/git/ref/heads/main"):
            return httpx.Response(200, json={"object": {"sha": "base-sha-123"}})
        if request.method == "POST" and request.url.path.endswith("/git/refs"):
            return httpx.Response(201, json={"ref": "refs/heads/patchpilot/abcdef12"})
        if request.method == "GET" and "/contents/src/billing.py" in request.url.path:
            return httpx.Response(200, json={"sha": "blob-sha-456"})
        if request.method == "PUT" and "/contents/src/billing.py" in request.url.path:
            return httpx.Response(200, json={"commit": {"sha": "commit-sha-789"}})
        if request.method == "POST" and request.url.path.endswith("/pulls"):
            return httpx.Response(
                201, json={"html_url": "https://github.com/acme/demo-repo/pull/42"}
            )
        return httpx.Response(404)

    publisher = GitHubPRPublisher("ghp_test", transport=httpx.MockTransport(handler))
    run = _sample_run(with_proof_bundle=True)
    result = await publisher.open_draft_pr(
        run, patched_files=run.patched_files, base_branch="main"
    )

    assert result.dry_run is False
    assert result.pr_url == "https://github.com/acme/demo-repo/pull/42"
    commit_req = requests_seen[3]
    assert commit_req[2] is not None
    decoded = base64.b64decode(str(commit_req[2]["content"])).decode("utf-8")
    assert decoded == run.patched_files["src/billing.py"]
    pr_req = requests_seen[4]
    assert pr_req[2] is not None
    assert pr_req[2]["draft"] is True
    assert pr_req[2]["head"] == "patchpilot/abcdef12"
    assert "### Proof-Carrying PR Card" in str(pr_req[2]["body"])
