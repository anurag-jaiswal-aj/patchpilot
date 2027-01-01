from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TypeVar

import httpx
import pytest
from pydantic import BaseModel

from agent.router import LLMResponse
from agent.schemas import (
    AuditLLMOutput,
    FileEdit,
    LLMUsageRecord,
    ModelTask,
    PatchProposal,
    PRResult,
    RunStatus,
    TriageResult,
)
from agent.workspace import LoadedWorkspace
from config import Settings
from db.runs import InMemoryRunRepository, RunRecord
from integrations.github_pr import DryRunPRPublisher, PRPublisher
from main import create_app
from resilience import SlidingWindowRateLimiter
from sandbox.base import ExecutionResult, SandboxProvider

TModel = TypeVar("TModel", bound=BaseModel)


class FakeRouter:
    def __init__(self, *, triage: TriageResult, patch: PatchProposal) -> None:
        self._triage = triage
        self._patch = patch

    def generate_structured(
        self,
        task: ModelTask,
        *,
        system_instruction: str,
        prompt: str,
        schema: type[TModel],
        deadline: float | None = None,
    ) -> LLMResponse[TModel]:
        del system_instruction, prompt, deadline
        if task == ModelTask.TRIAGE:
            payload: BaseModel = self._triage
        elif task == ModelTask.AUDIT:
            payload = AuditLLMOutput(approved=True, severity="LOW", findings=[])
        else:
            payload = self._patch
        return LLMResponse(
            parsed=schema.model_validate(payload.model_dump()),
            usage=LLMUsageRecord(task=task, provider="mock", model="mock-model", attempts=1),
        )


class FakeSandbox(SandboxProvider):
    def __init__(self, results: list[ExecutionResult]) -> None:
        self._results = list(results)

    def is_available(self) -> bool:
        return True

    def run(
        self,
        files: Mapping[str, str],
        command: Sequence[str],
        *,
        timeout_seconds: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        del files, command, timeout_seconds, env
        return self._results.pop(0)


class RecordingPRPublisher(PRPublisher):
    def __init__(self, *, pr_url: str = "https://github.com/acme/repo/pull/99") -> None:
        self.pr_url = pr_url
        self.calls: list[str] = []

    async def open_draft_pr(
        self,
        run: RunRecord,
        *,
        patched_files: Mapping[str, str],
        base_branch: str = "main",
    ) -> PRResult:
        del patched_files, base_branch
        self.calls.append(run.id)
        return PRResult(
            pr_url=self.pr_url,
            branch=f"patchpilot/{run.id[:8]}",
            title=f"fix({run.fixture_id})",
            body="body",
            dry_run=False,
        )


def _make_fixture(tmp_path: Path, name: str, source_rel_path: str) -> Path:
    fixture_dir = tmp_path / name
    src_file = fixture_dir / source_rel_path
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text("def compute() -> int:\n    return 1\n", encoding="utf-8")
    test_file = fixture_dir / "tests" / "test_mod.py"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text("def test_ok() -> None:\n    assert True\n", encoding="utf-8")
    (fixture_dir / "failure.txt").write_text(
        "FAILED tests/test_mod.py::test_ok - AssertionError: assert 1 == 2\n",
        encoding="utf-8",
    )
    (fixture_dir / "metadata.json").write_text(
        json.dumps(
            {
                "fixture_id": name,
                "expected_exception": "AssertionError",
                "failing_test": "tests/test_mod.py::test_ok",
                "test_command": ["pytest", "-q"],
            }
        ),
        encoding="utf-8",
    )
    return fixture_dir


def _repro_and_pass() -> list[ExecutionResult]:
    return [
        ExecutionResult(
            command=["pytest", "-q", "tests/test_mod.py::test_ok"],
            exit_code=1,
            stdout="FAILED tests/test_mod.py::test_ok - AssertionError: assert 1 == 2\n",
            stderr="",
            timed_out=False,
            duration_seconds=0.1,
        ),
        ExecutionResult(
            command=["pytest", "-q"],
            exit_code=0,
            stdout="1 passed in 0.01s\n",
            stderr="",
            timed_out=False,
            duration_seconds=0.1,
        ),
    ]


def _sign(secret: str, raw: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


async def _wait_for_status(
    client: httpx.AsyncClient, run_id: str, expected: set[str]
) -> dict[str, object]:
    for _ in range(100):
        resp = await client.get(f"/api/runs/{run_id}")
        assert resp.status_code == 200
        data = resp.json()
        if data["run"]["status"] in expected:
            return data  # type: ignore[no-any-return]
        await asyncio.sleep(0.02)
    raise AssertionError(f"Run {run_id} did not reach {expected}")


@pytest.mark.anyio
async def test_health_and_low_risk_run_with_sse_replay_and_lean_list(tmp_path: Path) -> None:
    _make_fixture(tmp_path, "low_bug", "src/calc.py")
    repo = InMemoryRunRepository()
    triage = TriageResult(
        exception_type="AssertionError",
        error_message_snippet="assert 1 == 2",
        failing_test_id="tests/test_mod.py::test_ok",
        suspected_files=["src/calc.py"],
        summary="Off by one",
    )
    patch = PatchProposal(
        rationale="Return 2",
        edits=[
            FileEdit(
                path="src/calc.py",
                updated_content="def compute() -> int:\n    return 2\n",
            )
        ],
    )
    app = create_app(
        Settings(_env_file=None),  # type: ignore[call-arg]
        repository=repo,
        pr_publisher=DryRunPRPublisher(),
        router=FakeRouter(triage=triage, patch=patch),
        sandbox=FakeSandbox(_repro_and_pass()),
        datasets_root=tmp_path,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        bad = await client.post("/api/runs", json={"fixture": "../../etc"})
        assert bad.status_code == 400

        created = await client.post("/api/runs", json={"fixture": "low_bug"})
        assert created.status_code == 202
        run_id = created.json()["id"]

        detail = await _wait_for_status(client, run_id, {RunStatus.READY_FOR_PR.value})
        assert detail["run"]["risk_level"] == "LOW"  # type: ignore[index]
        assert "src/calc.py" in detail["run"]["patched_files"]  # type: ignore[index]
        assert detail["proof_bundle"] is not None
        assert detail["proof_bundle"]["bundle_sha256"] == (  # type: ignore[index]
            detail["run"]["proof_bundle_json"]["bundle_sha256"]  # type: ignore[index]
        )
        events = detail["events"]
        seqs = [e["seq"] for e in events]  # type: ignore[attr-defined]
        assert seqs == list(range(1, len(seqs) + 1))
        event_types = [e["event_type"] for e in events]  # type: ignore[attr-defined]
        assert "pr.dry_run" in event_types
        assert event_types[-1] == "run.completed"

        listed = await client.get("/api/runs")
        assert listed.status_code == 200
        assert "patched_files" not in listed.json()[0]
        assert "proof_bundle_json" not in listed.json()[0]

        async with client.stream("GET", f"/api/runs/{run_id}/stream") as sse:
            assert sse.status_code == 200
            raw_sse = await sse.aread()
        text = raw_sse.decode("utf-8")
        assert "event: run.started" in text
        assert "event: risk_gate.evaluated" in text
        assert "event: run.completed" in text


@pytest.mark.anyio
async def test_high_risk_run_approve_concurrent_conflict_and_reject(tmp_path: Path) -> None:
    _make_fixture(tmp_path, "auth_bug", "src/auth/tokens.py")
    repo = InMemoryRunRepository()
    publisher = RecordingPRPublisher()
    triage = TriageResult(
        exception_type="AssertionError",
        error_message_snippet="assert 1 == 2",
        failing_test_id="tests/test_mod.py::test_ok",
        suspected_files=["src/auth/tokens.py"],
        summary="Token bug",
    )
    patch = PatchProposal(
        rationale="Fix token",
        edits=[
            FileEdit(
                path="src/auth/tokens.py",
                updated_content="def compute() -> int:\n    return 2\n",
            )
        ],
    )
    app = create_app(
        Settings(_env_file=None, patchpilot_api_token="topsecret"),  # type: ignore[call-arg]
        repository=repo,
        pr_publisher=publisher,
        router=FakeRouter(triage=triage, patch=patch),
        sandbox=FakeSandbox(_repro_and_pass()),
        datasets_root=tmp_path,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        unauth = await client.post("/api/runs", json={"fixture": "auth_bug"})
        assert unauth.status_code == 401

        headers = {"Authorization": "Bearer topsecret"}
        created = await client.post("/api/runs", json={"fixture": "auth_bug"}, headers=headers)
        assert created.status_code == 202
        run_id = created.json()["id"]

        await _wait_for_status(client, run_id, {RunStatus.AWAITING_APPROVAL.value})
        assert publisher.calls == []

        r1, r2 = await asyncio.gather(
            client.post(f"/api/runs/{run_id}/approve", json={"note": "LGTM"}, headers=headers),
            client.post(f"/api/runs/{run_id}/approve", json={"note": "dup"}, headers=headers),
        )
        codes = sorted([r1.status_code, r2.status_code])
        assert codes == [200, 409]
        assert publisher.calls == [run_id]

        detail = await client.get(f"/api/runs/{run_id}")
        assert detail.json()["run"]["status"] == RunStatus.PR_OPENED.value
        assert detail.json()["run"]["pr_url"] == "https://github.com/acme/repo/pull/99"

        # Separate run for reject path.
        r_rej_id = "rejectme01"
        repo.create_run(r_rej_id, fixture_id="auth_bug", status=RunStatus.AWAITING_APPROVAL)
        rej = await client.post(
            f"/api/runs/{r_rej_id}/reject",
            json={"note": "Needs security review"},
            headers=headers,
        )
        assert rej.status_code == 200
        assert rej.json()["status"] == RunStatus.REJECTED.value
        assert rej.json()["reviewer_note"] == "Needs security review"
        dup_rej = await client.post(f"/api/runs/{r_rej_id}/reject", json={}, headers=headers)
        assert dup_rej.status_code == 409


@pytest.mark.anyio
async def test_high_risk_approve_dry_run_transitions_to_pr_opened(tmp_path: Path) -> None:
    repo = InMemoryRunRepository()
    run_id = "dryrun01"
    repo.create_run(run_id, fixture_id="auth_bug", status=RunStatus.AWAITING_APPROVAL)
    app = create_app(
        Settings(_env_file=None),  # type: ignore[call-arg]
        repository=repo,
        pr_publisher=DryRunPRPublisher(),
        datasets_root=tmp_path,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.post(f"/api/runs/{run_id}/approve", json={"note": "ship dry"})
        assert resp.status_code == 200
        assert resp.json()["run"]["status"] == RunStatus.PR_OPENED.value
        assert resp.json()["pr"]["dry_run"] is True


@pytest.mark.anyio
async def test_github_webhook_hmac_verification() -> None:
    repo = InMemoryRunRepository()
    app_no_secret = create_app(Settings(_env_file=None), repository=repo)  # type: ignore[call-arg]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_no_secret), base_url="http://test"
    ) as client:
        missing = await client.post("/api/webhooks/github", content=b"{}")
        assert missing.status_code == 503

    secret = "whsec_test_123"
    app = create_app(
        Settings(_env_file=None, github_webhook_secret=secret),  # type: ignore[call-arg]
        repository=repo,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        bad = await client.post(
            "/api/webhooks/github",
            content=b'{"action":"completed"}',
            headers={"X-GitHub-Event": "workflow_run", "X-Hub-Signature-256": "sha256=bad"},
        )
        assert bad.status_code == 401

        ping_body = b'{"zen":"keep calm"}'
        ping = await client.post(
            "/api/webhooks/github",
            content=ping_body,
            headers={
                "X-GitHub-Event": "ping",
                "X-Hub-Signature-256": _sign(secret, ping_body),
            },
        )
        assert ping.status_code == 200
        assert ping.json()["accepted"] is False

        fail_body = json.dumps(
            {
                "action": "completed",
                "workflow_run": {"name": "CI", "conclusion": "failure"},
                "repository": {"html_url": "https://github.com/acme/api"},
            }
        ).encode("utf-8")
        accepted = await client.post(
            "/api/webhooks/github",
            content=fail_body,
            headers={
                "X-GitHub-Event": "workflow_run",
                "X-Hub-Signature-256": _sign(secret, fail_body),
            },
        )
        assert accepted.status_code == 202
        assert accepted.json()["accepted"] is True
        run_id = accepted.json()["run_id"]
        stored = repo.get_run(run_id)
        assert stored is not None
        assert stored.repo_url == "https://github.com/acme/api"


@pytest.mark.anyio
async def test_list_fixtures_endpoint(tmp_path: Path) -> None:
    _make_fixture(tmp_path, "zeta_bug", "src/z.py")
    _make_fixture(tmp_path, "alpha_bug", "src/a.py")
    (tmp_path / "alpha_bug" / "metadata.json").write_text("{broken-json", encoding="utf-8")
    empty_dir = tmp_path / "incomplete_dir"
    empty_dir.mkdir()

    app = create_app(
        Settings(_env_file=None),  # type: ignore[call-arg]
        repository=InMemoryRunRepository(),
        datasets_root=tmp_path,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.get("/api/fixtures")
        assert resp.status_code == 200
        data = resp.json()
        assert [item["fixture_id"] for item in data] == ["alpha_bug", "zeta_bug"]
        assert data[0]["expected_exception"] is None
        assert data[1]["expected_exception"] == "AssertionError"
        assert data[1]["failing_test"] == "tests/test_mod.py::test_ok"


@pytest.mark.anyio
async def test_api_flaky_check_aborts_run_as_flaky_test(tmp_path: Path) -> None:
    _make_fixture(tmp_path, "flaky_bug", "src/calc.py")
    repo = InMemoryRunRepository()
    triage = TriageResult(
        exception_type="AssertionError",
        error_message_snippet="assert 1 == 2",
        failing_test_id="tests/test_mod.py::test_ok",
        suspected_files=["src/calc.py"],
        summary="Flaky assertion",
    )
    patch = PatchProposal(
        rationale="Should never be applied",
        edits=[
            FileEdit(
                path="src/calc.py",
                updated_content="def compute() -> int:\n    return 2\n",
            )
        ],
    )
    app = create_app(
        Settings(_env_file=None),  # type: ignore[call-arg]
        repository=repo,
        pr_publisher=DryRunPRPublisher(),
        router=FakeRouter(triage=triage, patch=patch),
        sandbox=FakeSandbox(_repro_and_pass()),
        datasets_root=tmp_path,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        created = await client.post("/api/runs", json={"fixture": "flaky_bug", "flaky_check": True})
        assert created.status_code == 202
        run_id = created.json()["id"]
        detail = await _wait_for_status(client, run_id, {RunStatus.FLAKY_TEST.value})
        assert detail["proof_bundle"] is None


@pytest.mark.anyio
async def test_public_repo_run_no_failure_and_verified_proof_bundle() -> None:
    async def fake_fetcher(repo_url: str, *, ref: str | None = None) -> LoadedWorkspace:
        del ref
        return LoadedWorkspace(
            repo_id="acme/demo-repo" if "demo-repo" in repo_url else "acme/repo",
            files={
                "src/calc.py": "def compute() -> int:\n    return 1\n",
                "tests/test_mod.py": "def test_ok() -> None:\n    assert True\n",
            },
        )

    triage = TriageResult(
        exception_type="AssertionError",
        error_message_snippet="assert 1 == 2",
        failing_test_id="tests/test_mod.py::test_ok",
        suspected_files=["src/calc.py"],
        summary="Off by one",
    )
    patch = PatchProposal(
        rationale="Return 2",
        edits=[
            FileEdit(
                path="src/calc.py",
                updated_content="def compute() -> int:\n    return 2\n",
            )
        ],
    )
    passing_sb = FakeSandbox(
        [
            ExecutionResult(
                command=["pytest", "-q"],
                exit_code=0,
                stdout="1 passed\n",
                stderr="",
                timed_out=False,
                duration_seconds=0.1,
            )
        ]
    )
    app_ok = create_app(
        Settings(_env_file=None),  # type: ignore[call-arg]
        repository=InMemoryRunRepository(),
        pr_publisher=DryRunPRPublisher(),
        router=FakeRouter(triage=triage, patch=patch),
        sandbox=passing_sb,
        repo_fetcher=fake_fetcher,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_ok), base_url="http://test"
    ) as client:
        resp = await client.post("/api/runs", json={"repo_url": "https://github.com/acme/demo-repo"})
        assert resp.status_code == 202
        detail = await _wait_for_status(client, resp.json()["id"], {RunStatus.NO_FAILURE.value})
        assert detail["proof_bundle"] is None

    # Failing capture -> full remediation with ProofBundle and flaky_check default True.
    fail_capture = ExecutionResult(
        command=["pytest", "-q"],
        exit_code=1,
        stdout="FAILED tests/test_mod.py::test_ok - AssertionError: assert 1 == 2\n",
        stderr="",
        timed_out=False,
        duration_seconds=0.1,
    )
    app_fix = create_app(
        Settings(_env_file=None),  # type: ignore[call-arg]
        repository=InMemoryRunRepository(),
        pr_publisher=DryRunPRPublisher(),
        router=FakeRouter(triage=triage, patch=patch),
        sandbox=FakeSandbox([fail_capture, *_repro_and_pass(), _repro_and_pass()[1]]),
        repo_fetcher=fake_fetcher,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_fix), base_url="http://test"
    ) as client:
        # Capture (fail) + repro1 (fail) + repro2 (pass) would look flaky; disable flaky here.
        resp = await client.post(
            "/api/runs",
            json={
                "repo_url": "acme/demo-repo",
                "test_command": "pytest -q -m 'not slow'",
                "flaky_check": False,
            },
        )
        assert resp.status_code == 202
        detail = await _wait_for_status(client, resp.json()["id"], {RunStatus.READY_FOR_PR.value})
        assert detail["proof_bundle"] is not None
        assert detail["proof_bundle"]["verification"]["command"] == [  # type: ignore[index]
            "pytest",
            "-q",
            "-m",
            "not slow",
        ]


@pytest.mark.anyio
async def test_public_byok_rate_limit_command_allowlist_and_secret_scrubbing(
    tmp_path: Path,
) -> None:
    _make_fixture(tmp_path, "low_bug", "src/calc.py")
    repo = InMemoryRunRepository()

    class _LeakingRouter:
        def generate_structured(
            self,
            task: ModelTask,
            *,
            system_instruction: str,
            prompt: str,
            schema: type[TModel],
            deadline: float | None = None,
        ) -> LLMResponse[TModel]:
            del task, system_instruction, prompt, schema, deadline
            raise RuntimeError("Upstream error echoing KEY_GEMINI_SENTINEL and KEY_GROQ_SENTINEL")

    app = create_app(
        Settings(  # type: ignore[call-arg]
            _env_file=None,
            patchpilot_api_token="admin-token",
            allow_public_byok_runs=True,
            public_byok_rate_limit_per_hour=2,
            trust_proxy_headers=True,
        ),
        repository=repo,
        pr_publisher=DryRunPRPublisher(),
        router=_LeakingRouter(),
        sandbox=FakeSandbox(_repro_and_pass() * 4),
        public_rate_limiter=SlidingWindowRateLimiter(max_requests=2, window_seconds=3600.0),
        datasets_root=tmp_path,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        # CORS preflight explicitly allows BYOK headers.
        preflight = await client.options(
            "/api/runs",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "X-Gemini-Api-Key, X-Groq-Api-Key",
            },
        )
        allow_headers = preflight.headers.get("access-control-allow-headers", "").lower()
        assert "x-gemini-api-key" in allow_headers
        assert "x-groq-api-key" in allow_headers

        # Unauthenticated without X-Gemini-Api-Key -> 401.
        no_key = await client.post("/api/runs", json={"fixture": "low_bug"})
        assert no_key.status_code == 401

        # Strict pytest command allowlist.
        byok_headers = {
            "X-Gemini-Api-Key": "KEY_GEMINI_SENTINEL",
            "X-Groq-Api-Key": "KEY_GROQ_SENTINEL",
            "X-Forwarded-For": "spoofed-left-ip, 203.0.113.10",
        }
        for bad_cmd in (
            "pytest; rm -rf /",
            "python -c 'import os'",
            "pytest -p evil_plugin",
            "pytest -c /etc/bad.ini",
            "pytest --override-ini=foo=bar",
            "pytest ../escape.py",
        ):
            bad = await client.post(
                "/api/runs",
                json={"fixture": "low_bug", "test_command": bad_cmd},
                headers={**byok_headers, "Authorization": "Bearer admin-token"},
            )
            assert bad.status_code == 400, f"Expected 400 for {bad_cmd!r}"

        # Per-IP limit uses rightmost X-Forwarded-For IP (203.0.113.10), blocking spoofed left IP.
        r1 = await client.post("/api/runs", json={"fixture": "low_bug"}, headers=byok_headers)
        assert r1.status_code == 202
        r2 = await client.post(
            "/api/runs",
            json={"fixture": "low_bug"},
            headers={**byok_headers, "X-Forwarded-For": "different-spoof, 203.0.113.10"},
        )
        assert r2.status_code == 202
        r3 = await client.post(
            "/api/runs",
            json={"fixture": "low_bug"},
            headers={**byok_headers, "X-Forwarded-For": "another-spoof, 203.0.113.10"},
        )
        assert r3.status_code == 429

        # Authenticated bearer request bypasses BYOK rate limit.
        r_admin = await client.post(
            "/api/runs",
            json={"fixture": "low_bug"},
            headers={"Authorization": "Bearer admin-token"},
        )
        assert r_admin.status_code == 202

        # Verify BYOK secrets never leak into RunRecord, events, or scrubbed abort_reason.
        detail = await _wait_for_status(
            client,
            r1.json()["id"],
            {RunStatus.REPRODUCTION_FAILED.value, RunStatus.FAILED.value},
        )
        serialized = json.dumps(detail)
        assert "KEY_GEMINI_SENTINEL" not in serialized
        assert "KEY_GROQ_SENTINEL" not in serialized
