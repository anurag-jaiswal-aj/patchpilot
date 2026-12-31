from __future__ import annotations

import base64
import json
from datetime import UTC, datetime

import httpx
import pytest

from agent.schemas import RiskLevel, RunStatus
from db.runs import RunRecord
from integrations.github_pr import DryRunPRPublisher, GitHubPRPublisher, parse_github_repo


def _sample_run(repo_url: str | None = "https://github.com/acme/demo-repo") -> RunRecord:
    now = datetime.now(UTC)
    return RunRecord(
        id="abcdef1234567890",
        status=RunStatus.READY_FOR_PR,
        fixture_id="sample_bug_01",
        repo_url=repo_url,
        risk_level=RiskLevel.LOW,
        risk_reasons=[],
        final_diff="--- a/src/billing.py\n+++ b/src/billing.py\n-a\n+b\n",
        patched_files={"src/billing.py": "def total() -> int:\n    return 1\n"},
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
    run = _sample_run(repo_url=None)
    result = await DryRunPRPublisher().open_draft_pr(run, patched_files=run.patched_files)
    assert result.dry_run is True
    assert result.pr_url is None
    assert result.branch == "patchpilot/abcdef12"
    assert "sample_bug_01" in result.body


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
    run = _sample_run()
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
