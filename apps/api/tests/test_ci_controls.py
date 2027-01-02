from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel

from action_entrypoint import count_recent_patchpilot_prs, run_action
from agent.dedup import compute_failure_fingerprint, normalize_repo_key
from agent.graph import run_remediation
from agent.policy import load_policy_from_workspace
from agent.router import LLMResponse
from agent.schemas import (
    AuditLLMOutput,
    FailureReport,
    FileEdit,
    LLMUsageRecord,
    ModelTask,
    PatchProposal,
    PRResult,
    RiskLevel,
    RunStatus,
    TriageResult,
)
from agent.test_reports import TestReportSummary
from db.runs import InMemoryRunRepository, RepositoryRateLimiter
from sandbox.base import ExecutionResult, SandboxProvider


class _StubSandbox(SandboxProvider):
    def __init__(self, results: list[ExecutionResult]) -> None:
        self._results = list(results)

    def is_available(self) -> bool:
        return True

    def run(
        self,
        files: Any,
        command: Any,
        *,
        timeout_seconds: int | None = None,
        env: Any = None,
    ) -> ExecutionResult:
        del files, command, timeout_seconds, env
        return self._results.pop(0)


class _CountingRouter:
    def __init__(self) -> None:
        self.calls: list[ModelTask] = []

    def generate_structured(
        self,
        task: ModelTask,
        *,
        system_instruction: str,
        prompt: str,
        schema: type[BaseModel],
        deadline: float | None = None,
    ) -> LLMResponse[Any]:
        del system_instruction, prompt, schema, deadline
        self.calls.append(task)
        if task == ModelTask.TRIAGE:
            parsed: Any = TriageResult(
                exception_type="AssertionError",
                error_message_snippet="assert 1 == 2",
                failing_test_id="tests/test_app.py::test_val",
                suspected_files=["src/app.py"],
                summary="returns 1 instead of 2",
            )
            model = "gemini-3.5-flash-lite"
            provider = "gemini"
        elif task == ModelTask.PATCH:
            parsed = PatchProposal(
                rationale="Fix return value",
                edits=[FileEdit(path="src/app.py", updated_content="def val():\n    return 2\n")],
            )
            model = "gemini-3.8-flash"
            provider = "gemini"
        else:
            parsed = AuditLLMOutput(approved=True, severity="LOW", findings=[])
            model = "openai/gpt-oss-120b"
            provider = "groq"
        return LLMResponse(
            parsed=parsed,
            usage=LLMUsageRecord(
                task=task,
                provider=provider,
                model=model,
                attempts=1,
                input_tokens=10,
                output_tokens=10,
            ),
        )


def _fail_exec() -> ExecutionResult:
    return ExecutionResult(
        command=["pytest", "-q"],
        exit_code=1,
        stdout="FAILED tests/test_app.py::test_val - AssertionError: assert 1 == 2\n",
        stderr="",
        timed_out=False,
        duration_seconds=0.1,
        test_report=TestReportSummary(
            format="junit_xml",
            total=1,
            passed=0,
            failed=1,
            errors=0,
            skipped=0,
            failed_ids=("tests.test_app::test_val",),
        ),
    )


def _pass_exec() -> ExecutionResult:
    return ExecutionResult(
        command=["pytest", "-q"],
        exit_code=0,
        stdout="1 passed\n",
        stderr="",
        timed_out=False,
        duration_seconds=0.1,
        test_report=TestReportSummary(
            format="junit_xml",
            total=1,
            passed=1,
            failed=0,
            errors=0,
            skipped=0,
            passed_ids=("tests.test_app::test_val",),
        ),
    )


def test_repository_rate_limiter_persists_across_instances_and_rolls_window() -> None:
    repo = InMemoryRunRepository()
    limiter_a = RepositoryRateLimiter(repo, max_requests=2, window_seconds=3600)
    limiter_b = RepositoryRateLimiter(repo, max_requests=2, window_seconds=3600)

    t0 = datetime(2027, 1, 1, 12, 0, 0, tzinfo=UTC)
    assert repo.check_rate_limit("1.2.3.4", max_requests=2, window_seconds=3600, now=t0) is True
    assert repo.check_rate_limit("1.2.3.4", max_requests=2, window_seconds=3600, now=t0) is True
    assert repo.check_rate_limit("1.2.3.4", max_requests=2, window_seconds=3600, now=t0) is False
    # Next window allows again
    t1 = t0 + timedelta(hours=1, seconds=1)
    assert repo.check_rate_limit("1.2.3.4", max_requests=2, window_seconds=3600, now=t1) is True

    # Shared backing store across distinct limiter instances
    assert limiter_a.allow("9.9.9.9") is True
    assert limiter_b.allow("9.9.9.9") is True
    assert limiter_a.allow("9.9.9.9") is False


def test_failure_fingerprint_is_deterministic() -> None:
    assert normalize_repo_key("https://github.com/Owner/Repo.git") == "owner/repo"
    fp1 = compute_failure_fingerprint(
        "https://github.com/Owner/Repo.git",
        ["python3", "-m", "pytest", "-q"],
        ["test:b", "test:a"],
    )
    fp2 = compute_failure_fingerprint(
        "owner/repo",
        ["pytest", "-q"],
        ["test:a", "test:b"],
    )
    assert fp1 == fp2


def test_dedup_short_circuits_repeat_failure_and_force_bypasses() -> None:
    repo = InMemoryRunRepository()
    ws = {
        "src/app.py": "def val():\n    return 1\n",
        "tests/test_app.py": "from src.app import val\ndef test_val():\n    assert val() == 2\n",
    }
    report = FailureReport(
        fixture_id="sample_bug_01",
        raw_trace="FAILED tests/test_app.py::test_val - AssertionError: assert 1 == 2\n",
    )

    def _dedup(
        fp: str, rk: str, cmd: str, rid: str, win: int, force: bool
    ) -> Any:
        return repo.check_and_record_fingerprint(
            fp, repo_key=rk, test_command=cmd, run_id=rid, window_minutes=win, force=force
        )

    # Run 1 succeeds and records fingerprint.
    r1_router = _CountingRouter()
    r1 = run_remediation(
        report=report,
        workspace_files=ws,
        router=r1_router,
        sandbox=_StubSandbox([_fail_exec(), _pass_exec()]),
        dedup_check=_dedup,
        run_id="run-1",
        repo_key="sample_bug_01",
    )
    assert r1.status == RunStatus.READY_FOR_PR
    assert ModelTask.PATCH in r1_router.calls

    # Run 2 hits dedup cache -> 0 PATCH / AUDIT LLM calls!
    r2_events: list[str] = []
    r2_router = _CountingRouter()
    r2 = run_remediation(
        report=report,
        workspace_files=ws,
        router=r2_router,
        sandbox=_StubSandbox([_fail_exec()]),
        dedup_check=_dedup,
        on_event=lambda ev, _p: r2_events.append(ev),
        run_id="run-2",
        repo_key="sample_bug_01",
    )
    assert r2.status == RunStatus.DEDUPLICATED
    assert "run-1" in (r2.abort_reason or "")
    assert ModelTask.PATCH not in r2_router.calls
    assert ModelTask.AUDIT not in r2_router.calls
    assert "run.deduplicated" in r2_events

    # Run 3 with force=True bypasses dedup and updates fingerprint to run-3.
    r3_router = _CountingRouter()
    r3 = run_remediation(
        report=report,
        workspace_files=ws,
        router=r3_router,
        sandbox=_StubSandbox([_fail_exec(), _pass_exec()]),
        dedup_check=_dedup,
        force=True,
        run_id="run-3",
        repo_key="sample_bug_01",
    )
    assert r3.status == RunStatus.READY_FOR_PR
    assert ModelTask.PATCH in r3_router.calls


def test_policy_validates_dedup_and_pr_circuit_breaker_fields() -> None:
    valid = load_policy_from_workspace(
        {".patchpilot.yml": "dedup_window_minutes: 30\nmax_prs_per_day: 2\n"}
    )
    assert valid.policy.dedup_window_minutes == 30
    assert valid.policy.max_prs_per_day == 2
    assert valid.warnings == []

    invalid = load_policy_from_workspace(
        {".patchpilot.yml": "dedup_window_minutes: 9999\nmax_prs_per_day: 0\n"}
    )
    assert len(invalid.warnings) == 1
    assert invalid.policy.dedup_window_minutes == 60
    assert invalid.policy.max_prs_per_day == 5


def test_graph_pr_circuit_breaker_escalates_to_awaiting_approval() -> None:
    ws = {
        ".patchpilot.yml": "max_prs_per_day: 2\n",
        "src/app.py": "def val():\n    return 1\n",
        "tests/test_app.py": "from src.app import val\ndef test_val():\n    assert val() == 2\n",
    }
    report = FailureReport(
        fixture_id="demo/repo",
        raw_trace="FAILED tests/test_app.py::test_val - AssertionError: assert 1 == 2\n",
    )
    res = run_remediation(
        report=report,
        workspace_files=ws,
        router=_CountingRouter(),
        sandbox=_StubSandbox([_fail_exec(), _pass_exec()]),
        recent_pr_count_fn=lambda _rk: 2,
        repo_key="demo/repo",
    )
    assert res.status == RunStatus.AWAITING_APPROVAL
    assert res.risk_assessment is not None
    assert res.risk_assessment.level == RiskLevel.HIGH
    assert any("PR circuit breaker tripped: 2/2" in r for r in res.risk_assessment.reasons)
    assert res.proof_bundle is not None
    assert any(
        "PR circuit breaker tripped: 2/2" in r for r in res.proof_bundle.policy.risk_reasons
    )


def test_action_pr_circuit_breaker_counts_recent_patchpilot_prs_and_blocks(
    tmp_path: Path,
) -> None:
    now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=UTC)
    recent_iso = (now - timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    old_iso = (now - timedelta(hours=30)).isoformat().replace("+00:00", "Z")

    def _handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/repos/org/repo/pulls"
        return httpx.Response(
            200,
            json=[
                {"head": {"ref": "patchpilot/abc"}, "title": "fix: a", "created_at": recent_iso},
                {
                    "head": {"ref": "bot/fix"},
                    "title": "[PatchPilot] fix: b",
                    "created_at": recent_iso,
                },
                {"head": {"ref": "patchpilot/old"}, "title": "fix: old", "created_at": old_iso},
                {"head": {"ref": "feature/human"}, "title": "docs", "created_at": recent_iso},
            ],
        )

    transport = httpx.MockTransport(_handler)
    with httpx.Client(transport=transport) as client:
        assert count_recent_patchpilot_prs("org/repo", "tok", hours=24, client=client, now=now) == 2

    # Wire into run_action with max_prs_per_day: 2 -> skips PR opener & saves patch artifact!
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / ".patchpilot.yml").write_text("max_prs_per_day: 2\n", encoding="utf-8")
    (tmp_path / "src" / "app.py").write_text("def val():\n    return 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_app.py").write_text(
        "def test_val():\n    assert False\n", encoding="utf-8"
    )
    failure_log = tmp_path / "failure.txt"
    failure_log.write_text(
        "FAILED tests/test_app.py::test_val - AssertionError: assert 1 == 2\n", encoding="utf-8"
    )
    out_file = tmp_path / "gh_output.txt"
    sum_file = tmp_path / "gh_summary.md"

    class _NeverCalledPublisher:
        async def open_draft_pr(self, *args: Any, **kwargs: Any) -> PRResult:
            raise AssertionError("Circuit breaker must block Draft PR creation")

    fresh_now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    live_transport = httpx.MockTransport(
        lambda _req: httpx.Response(
            200,
            json=[
                {"head": {"ref": "patchpilot/1"}, "title": "fix 1", "created_at": fresh_now},
                {"head": {"ref": "patchpilot/2"}, "title": "fix 2", "created_at": fresh_now},
            ],
        )
    )
    with httpx.Client(transport=live_transport) as client:
        rc = run_action(
            env={
                "GITHUB_WORKSPACE": str(tmp_path),
                "GITHUB_REPOSITORY": "org/repo",
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_STEP_SUMMARY": str(sum_file),
                "INPUT_GITHUB_TOKEN": "ghs_test",
                "INPUT_FAILURE_LOG": str(failure_log),
                "INPUT_FLAKY_CHECK": "false",
                "INPUT_OPEN_PR": "true",
                "INPUT_SANDBOX": "docker",
            },
            router=_CountingRouter(),
            sandbox=_StubSandbox([_fail_exec(), _pass_exec()]),
            pr_publisher=_NeverCalledPublisher(),  # type: ignore[arg-type]
            github_client=client,
        )

    assert rc == 0
    assert "status=AWAITING_APPROVAL" in out_file.read_text(encoding="utf-8")
    summary_md = sum_file.read_text(encoding="utf-8")
    assert "PR circuit breaker tripped: 2/2" in summary_md
    assert (tmp_path / ".patchpilot" / "remediation.patch").is_file()


def test_action_pr_circuit_breaker_fails_closed_on_github_error(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "app.py").write_text("def val():\n    return 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_app.py").write_text(
        "def test_val():\n    assert False\n", encoding="utf-8"
    )
    failure_log = tmp_path / "failure.txt"
    failure_log.write_text(
        "FAILED tests/test_app.py::test_val - AssertionError: assert 1 == 2\n", encoding="utf-8"
    )
    out_file = tmp_path / "gh_output.txt"
    sum_file = tmp_path / "gh_summary.md"

    class _NeverCalledPublisher:
        async def open_draft_pr(self, *args: Any, **kwargs: Any) -> PRResult:
            raise AssertionError("Circuit breaker error must fail closed")

    err_transport = httpx.MockTransport(lambda _req: httpx.Response(503, text="unavailable"))
    with httpx.Client(transport=err_transport) as client:
        rc = run_action(
            env={
                "GITHUB_WORKSPACE": str(tmp_path),
                "GITHUB_REPOSITORY": "org/repo",
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_STEP_SUMMARY": str(sum_file),
                "INPUT_GITHUB_TOKEN": "ghs_test",
                "INPUT_FAILURE_LOG": str(failure_log),
                "INPUT_FLAKY_CHECK": "false",
                "INPUT_OPEN_PR": "true",
                "INPUT_SANDBOX": "docker",
            },
            router=_CountingRouter(),
            sandbox=_StubSandbox([_fail_exec(), _pass_exec()]),
            pr_publisher=_NeverCalledPublisher(),  # type: ignore[arg-type]
            github_client=client,
        )

    assert rc == 0
    assert "status=AWAITING_APPROVAL" in out_file.read_text(encoding="utf-8")
    assert "failed closed" in sum_file.read_text(encoding="utf-8")
