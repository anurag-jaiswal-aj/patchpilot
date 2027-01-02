from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar

import pytest
import yaml
from pydantic import BaseModel

from action_entrypoint import resolve_base_branch, run_action
from agent.router import LLMResponse
from agent.schemas import (
    AuditLLMOutput,
    FileEdit,
    LLMUsageRecord,
    ModelTask,
    PatchProposal,
    PRResult,
    TriageResult,
)
from agent.test_reports import TestReportSummary
from db.runs import RunRecord
from integrations.github_pr import PRPublisher
from sandbox.base import ExecutionResult, SandboxProvider

TModel = TypeVar("TModel", bound=BaseModel)
REPO_ROOT = Path(__file__).resolve().parents[3]


class _FakeRouter:
    def __init__(self, *, triage: TriageResult, patch: PatchProposal) -> None:
        self._triage = triage
        self._patch = patch
        self.calls = 0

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
        self.calls += 1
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


class _FakeSandbox(SandboxProvider):
    def __init__(self, results: list[ExecutionResult]) -> None:
        self._results = list(results)
        self.commands: list[list[str]] = []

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
        del files, timeout_seconds, env
        self.commands.append(list(command))
        return self._results.pop(0)


class _SpyPRPublisher(PRPublisher):
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def open_draft_pr(
        self,
        run: RunRecord,
        *,
        patched_files: Mapping[str, str],
        base_branch: str = "main",
    ) -> PRResult:
        del patched_files
        assert run.repo_url is not None
        self.calls.append((run.repo_url, base_branch))
        return PRResult(
            pr_url="https://github.com/acme/repo/pull/77",
            branch=f"patchpilot/{run.id[:8]}",
            title=f"fix({run.fixture_id})",
            body="proof card",
            dry_run=False,
            bot_commit_sha="deadbeef1234",
        )


def _parse_outputs(path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            result[k] = v
    return result


def _setup_repo(tmp_path: Path, src_rel: str) -> Path:
    repo = tmp_path / "repo"
    src_file = repo / src_rel
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text("def calc() -> int:\n    return 1\n", encoding="utf-8")
    tests_dir = repo / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)
    (tests_dir / "test_calc.py").write_text("def test_calc() -> None:\n    assert True\n")
    return repo


def _fail_result(cmd: list[str] | None = None) -> ExecutionResult:
    return ExecutionResult(
        command=cmd or ["pytest", "-q"],
        exit_code=1,
        stdout="FAILED tests/test_calc.py::test_calc - AssertionError: assert 1 == 2\n",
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
            failed_ids=("tests.test_calc::test_calc",),
        ),
    )


def _pass_result(cmd: list[str] | None = None) -> ExecutionResult:
    return ExecutionResult(
        command=cmd or ["pytest", "-q"],
        exit_code=0,
        stdout="1 passed in 0.01s\n",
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
            passed_ids=("tests.test_calc::test_calc",),
        ),
    )


def test_resolve_base_branch_guards_tag_refs() -> None:
    assert resolve_base_branch({"INPUT_BASE_BRANCH": "develop", "GITHUB_BASE_REF": "main"}) == (
        "develop"
    )
    assert resolve_base_branch({"GITHUB_BASE_REF": "release"}) == "release"
    assert resolve_base_branch({"GITHUB_REF_NAME": "feature-x", "GITHUB_REF_TYPE": "branch"}) == (
        "feature-x"
    )
    assert resolve_base_branch({"GITHUB_REF_NAME": "feature-y"}) == "feature-y"
    assert resolve_base_branch({"GITHUB_REF_NAME": "v1.2.3", "GITHUB_REF_TYPE": "tag"}) == "main"
    assert resolve_base_branch({}) == "main"


def test_action_low_risk_opens_draft_pr_and_writes_outputs_without_secrets(
    tmp_path: Path, capsys: Any
) -> None:
    repo = _setup_repo(tmp_path, "src/calc.py")
    log_file = tmp_path / "fail.log"
    log_file.write_text("FAILED tests/test_calc.py::test_calc - AssertionError\n")
    gh_out = tmp_path / "github_output.txt"
    gh_sum = tmp_path / "step_summary.md"

    router = _FakeRouter(
        triage=TriageResult(
            exception_type="AssertionError",
            error_message_snippet="assert 1 == 2",
            failing_test_id="tests/test_calc.py::test_calc",
            suspected_files=["src/calc.py"],
            summary="Wrong return value",
        ),
        patch=PatchProposal(
            rationale="Return 2",
            edits=[
                FileEdit(
                    path="src/calc.py",
                    updated_content="def calc() -> int:\n    return 2\n",
                )
            ],
        ),
    )
    sandbox = _FakeSandbox([_fail_result(), _fail_result(), _pass_result()])
    publisher = _SpyPRPublisher()

    env = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_WORKSPACE": str(tmp_path),
        "GITHUB_REPOSITORY": "acme/repo",
        "GITHUB_REF_NAME": "main",
        "GITHUB_REF_TYPE": "branch",
        "GITHUB_OUTPUT": str(gh_out),
        "GITHUB_STEP_SUMMARY": str(gh_sum),
        "INPUT_GEMINI_API_KEY": "SUPER_SECRET_GEMINI_KEY",
        "INPUT_GITHUB_TOKEN": "SUPER_SECRET_GH_TOKEN",
        "INPUT_WORKING_DIRECTORY": "repo",
        "INPUT_FAILURE_LOG": str(log_file),
        "INPUT_TEST_COMMAND": "pytest -q -m 'not slow'",
        "INPUT_FLAKY_CHECK": "true",
        "INPUT_OPEN_PR": "true",
        "INPUT_SANDBOX": "ci_runner",
    }
    import httpx

    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=[]))
    with httpx.Client(transport=transport) as gh_client:
        code = run_action(
            env=env,
            router=router,
            sandbox=sandbox,
            pr_publisher=publisher,
            github_client=gh_client,
        )
    assert code == 0
    assert publisher.calls == [("acme/repo", "main")]
    assert sandbox.commands[-1] == ["pytest", "-q", "-m", "not slow"]

    outputs = _parse_outputs(gh_out)
    assert outputs["status"] == "PR_OPENED"
    assert outputs["risk_level"] == "LOW"
    assert outputs["pr_url"] == "https://github.com/acme/repo/pull/77"
    assert len(outputs["proof_bundle_sha256"]) == 64

    summary = gh_sum.read_text(encoding="utf-8")
    assert "### Proof-Carrying PR Card" in summary
    assert "network=on" in summary  # Honest proof for ci_runner.
    assert "flaky_checks=2" in summary

    stdout = capsys.readouterr().out
    for blob in (stdout, gh_out.read_text(encoding="utf-8"), summary):
        assert "SUPER_SECRET_GEMINI_KEY" not in blob
        assert "SUPER_SECRET_GH_TOKEN" not in blob

    assert repo.exists()


def test_action_high_risk_never_opens_pr_and_saves_patch_artifact(tmp_path: Path) -> None:
    repo = _setup_repo(tmp_path, "src/auth/tokens.py")
    log_file = tmp_path / "fail.log"
    log_file.write_text("FAILED tests/test_calc.py::test_calc - AssertionError\n")
    gh_out = tmp_path / "github_output.txt"
    gh_sum = tmp_path / "step_summary.md"

    router = _FakeRouter(
        triage=TriageResult(
            exception_type="AssertionError",
            error_message_snippet="assert 1 == 2",
            failing_test_id="tests/test_calc.py::test_calc",
            suspected_files=["src/auth/tokens.py"],
            summary="Auth token bug",
        ),
        patch=PatchProposal(
            rationale="Fix token calc",
            edits=[
                FileEdit(
                    path="src/auth/tokens.py",
                    updated_content="def calc() -> int:\n    return 2\n",
                )
            ],
        ),
    )
    sandbox = _FakeSandbox([_fail_result(), _pass_result()])
    publisher = _SpyPRPublisher()

    env = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_REPOSITORY": "acme/repo",
        "GITHUB_OUTPUT": str(gh_out),
        "GITHUB_STEP_SUMMARY": str(gh_sum),
        "INPUT_GEMINI_API_KEY": "gk",
        "INPUT_GITHUB_TOKEN": "ghp",
        "INPUT_FAILURE_LOG": str(log_file),
        "INPUT_FLAKY_CHECK": "false",
        "INPUT_OPEN_PR": "true",
        "INPUT_SANDBOX": "ci_runner",
    }
    import httpx

    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=[]))
    with httpx.Client(transport=transport) as gh_client:
        code = run_action(
            env=env,
            router=router,
            sandbox=sandbox,
            pr_publisher=publisher,
            github_client=gh_client,
        )
    assert code == 0
    assert publisher.calls == []

    outputs = _parse_outputs(gh_out)
    assert outputs["status"] == "AWAITING_APPROVAL"
    assert outputs["risk_level"] == "HIGH"
    assert outputs["pr_url"] == ""
    assert outputs["patch_path"].endswith("remediation.patch")
    patch_text = Path(outputs["patch_path"]).read_text(encoding="utf-8")
    assert "+    return 2" in patch_text

    summary = gh_sum.read_text(encoding="utf-8")
    assert "Manual Review Required" in summary
    assert "### Proof-Carrying PR Card" in summary
    assert "src/auth/tokens.py" in summary


def test_action_flaky_test_and_no_failure_exit_zero_with_no_pr(tmp_path: Path) -> None:
    repo = _setup_repo(tmp_path, "src/calc.py")
    log_file = tmp_path / "fail.log"
    log_file.write_text("FAILED tests/test_calc.py::test_calc - AssertionError\n")
    gh_out = tmp_path / "flaky_out.txt"
    gh_sum = tmp_path / "flaky_sum.md"
    publisher = _SpyPRPublisher()
    router = _FakeRouter(
        triage=TriageResult(
            exception_type="AssertionError",
            error_message_snippet="assert 1 == 2",
            failing_test_id="tests/test_calc.py::test_calc",
            suspected_files=["src/calc.py"],
            summary="Flaky test",
        ),
        patch=PatchProposal(
            rationale="Unused",
            edits=[
                FileEdit(
                    path="src/calc.py",
                    updated_content="def calc() -> int:\n    return 2\n",
                )
            ],
        ),
    )

    flaky_code = run_action(
        env={
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKSPACE": str(repo),
            "GITHUB_REPOSITORY": "acme/repo",
            "GITHUB_OUTPUT": str(gh_out),
            "GITHUB_STEP_SUMMARY": str(gh_sum),
            "INPUT_FAILURE_LOG": str(log_file),
            "INPUT_FLAKY_CHECK": "true",
            "INPUT_OPEN_PR": "true",
            "INPUT_SANDBOX": "ci_runner",
        },
        router=router,
        sandbox=_FakeSandbox([_fail_result(), _pass_result()]),
        pr_publisher=publisher,
    )
    assert flaky_code == 0
    assert publisher.calls == []
    assert _parse_outputs(gh_out)["status"] == "FLAKY_TEST"

    # No failure-log + passing tests -> NO_FAILURE with 0 LLM calls.
    ok_out = tmp_path / "ok_out.txt"
    ok_sum = tmp_path / "ok_sum.md"
    router_unused = _FakeRouter(
        triage=TriageResult(
            exception_type="AssertionError",
            error_message_snippet="",
            failing_test_id="",
            suspected_files=[],
            summary="",
        ),
        patch=PatchProposal(
            rationale="Unused",
            edits=[FileEdit(path="src/calc.py", updated_content="pass\n")],
        ),
    )
    ok_code = run_action(
        env={
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKSPACE": str(repo),
            "GITHUB_REPOSITORY": "acme/repo",
            "GITHUB_OUTPUT": str(ok_out),
            "GITHUB_STEP_SUMMARY": str(ok_sum),
            "INPUT_OPEN_PR": "true",
            "INPUT_SANDBOX": "ci_runner",
        },
        router=router_unused,
        sandbox=_FakeSandbox([_pass_result()]),
        pr_publisher=publisher,
    )
    assert ok_code == 0
    assert router_unused.calls == 0
    assert _parse_outputs(ok_out)["status"] == "NO_FAILURE"


def test_action_and_example_workflow_yaml_are_valid_and_injection_safe() -> None:
    action_path = REPO_ROOT / "action.yml"
    workflow_path = REPO_ROOT / "docs" / "examples" / "patchpilot-workflow.yml"

    action_doc = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    workflow_doc = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))

    assert action_doc["runs"]["using"] == "composite"
    steps = action_doc["runs"]["steps"]
    assert isinstance(steps, list) and len(steps) == 3
    for step in steps:
        run_script = step.get("run", "")
        assert "${{ inputs." not in run_script
        assert "GITHUB_ENV" not in run_script

    assert "permissions" in workflow_doc
    assert workflow_doc["permissions"]["pull-requests"] == "write"
    assert "jobs" in workflow_doc


def test_action_posts_sanitized_telemetry_and_tolerates_ingest_failure(
    tmp_path: Path,
) -> None:
    import json

    import httpx

    repo = _setup_repo(tmp_path, "src/calc.py")
    log_file = tmp_path / "fail.log"
    log_file.write_text("FAILED tests/test_calc.py::test_calc - AssertionError\n")
    gh_out = tmp_path / "github_output.txt"
    gh_sum = tmp_path / "step_summary.md"

    def _make_router() -> _FakeRouter:
        return _FakeRouter(
            triage=TriageResult(
                exception_type="AssertionError",
                error_message_snippet="assert 1 == 2",
                failing_test_id="tests/test_calc.py::test_calc",
                suspected_files=["src/calc.py"],
                summary="Wrong return value",
            ),
            patch=PatchProposal(
                rationale="Return 2",
                edits=[
                    FileEdit(
                        path="src/calc.py",
                        updated_content="def calc() -> int:\n    return 2\n",
                    )
                ],
            ),
        )

    captured: list[tuple[str, str, dict[str, Any], str]] = []

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        raw = request.content.decode("utf-8")
        captured.append(
            (
                str(request.url),
                request.headers.get("Authorization", ""),
                json.loads(raw),
                raw,
            )
        )
        return httpx.Response(201, json={"id": "ok"})

    base_env = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_WORKSPACE": str(tmp_path),
        "GITHUB_REPOSITORY": "acme/repo",
        "GITHUB_REF_NAME": "main",
        "GITHUB_REF_TYPE": "branch",
        "GITHUB_OUTPUT": str(gh_out),
        "GITHUB_STEP_SUMMARY": str(gh_sum),
        "INPUT_GEMINI_API_KEY": "SUPER_SECRET_GEMINI_KEY",
        "INPUT_GITHUB_TOKEN": "SUPER_SECRET_GH_TOKEN",
        "INPUT_CONTROL_PLANE_URL": "https://cp.example.com/",
        "INPUT_CONTROL_PLANE_TOKEN": "SUPER_SECRET_CP_TOKEN",
        "INPUT_WORKING_DIRECTORY": "repo",
        "INPUT_FAILURE_LOG": str(log_file),
        "INPUT_FLAKY_CHECK": "false",
        "INPUT_OPEN_PR": "true",
        "INPUT_SANDBOX": "ci_runner",
    }

    gh_transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=[]))
    with (
        httpx.Client(transport=gh_transport) as gh_client,
        httpx.Client(transport=httpx.MockTransport(_ok_handler)) as tel_client,
    ):
        code = run_action(
            env=base_env,
            router=_make_router(),
            sandbox=_FakeSandbox([_fail_result(), _pass_result()]),
            pr_publisher=_SpyPRPublisher(),
            github_client=gh_client,
            telemetry_client=tel_client,
        )
    assert code == 0
    assert len(captured) == 1
    url, auth_header, body, raw_body = captured[0]
    assert url == "https://cp.example.com/api/runs/ingest-action"
    assert auth_header == "Bearer SUPER_SECRET_CP_TOKEN"
    assert body["pr_url"] == "https://github.com/acme/repo/pull/77"
    assert body["bot_commit_sha"] == "deadbeef1234"
    assert body["proof_bundle"] is not None
    assert "SUPER_SECRET_GEMINI_KEY" not in raw_body
    assert "SUPER_SECRET_GH_TOKEN" not in raw_body
    assert "SUPER_SECRET_CP_TOKEN" not in raw_body

    # Ingest timeout / HTTP 500 must NEVER fail the consumer CI job.
    def _timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("control plane unreachable")

    with (
        httpx.Client(transport=gh_transport) as gh_client,
        httpx.Client(transport=httpx.MockTransport(_timeout_handler)) as tel_client,
    ):
        code_timeout = run_action(
            env=base_env,
            router=_make_router(),
            sandbox=_FakeSandbox([_fail_result(), _pass_result()]),
            pr_publisher=_SpyPRPublisher(),
            github_client=gh_client,
            telemetry_client=tel_client,
        )
    assert code_timeout == 0

    with (
        httpx.Client(transport=gh_transport) as gh_client,
        httpx.Client(
            transport=httpx.MockTransport(lambda _r: httpx.Response(500, text="boom"))
        ) as tel_client,
    ):
        code_500 = run_action(
            env=base_env,
            router=_make_router(),
            sandbox=_FakeSandbox([_fail_result(), _pass_result()]),
            pr_publisher=_SpyPRPublisher(),
            github_client=gh_client,
            telemetry_client=tel_client,
        )
    assert code_500 == 0
    assert repo.exists()


def test_action_grade_pr_passing_baseline_sticky_comment_and_exit_codes(
    tmp_path: Path,
) -> None:
    import json
    import subprocess

    import httpx

    from action_grade_pr import GRADE_CARD_MARKER

    repo = tmp_path / "demo_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    src_file = repo / "src" / "calc.py"
    src_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text(
        "from src.calc import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "config", "user.name", "CI"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
    base_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True
    ).strip()

    subprocess.run(["git", "checkout", "-b", "feat"], cwd=repo, check=True, capture_output=True)
    src_file.write_text(
        "def add(a: int, b: int) -> int:\n    # Explicit sum\n    return a + b\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "feat"], cwd=repo, check=True, capture_output=True)
    head_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True
    ).strip()

    event_file = tmp_path / "event.json"
    event_file.write_text(
        json.dumps(
            {
                "pull_request": {
                    "number": 12,
                    "base": {"sha": base_sha},
                    "head": {"sha": head_sha},
                }
            }
        ),
        encoding="utf-8",
    )
    gh_out = tmp_path / "grade_out.txt"
    gh_sum = tmp_path / "grade_sum.md"

    posted_methods: list[tuple[str, str]] = []
    comments_store: list[dict[str, Any]] = []

    def _gh_handler(request: httpx.Request) -> httpx.Response:
        posted_methods.append((request.method, str(request.url.path)))
        if request.method == "GET":
            return httpx.Response(200, json=comments_store)
        body = json.loads(request.content.decode("utf-8"))
        if request.method == "POST":
            item = {
                "id": 99,
                "body": body["body"],
                "html_url": "https://github.com/acme/repo/pull/12#issuecomment-99",
            }
            comments_store.append(item)
            return httpx.Response(201, json=item)
        if request.method == "PATCH":
            comments_store[0]["body"] = body["body"]
            return httpx.Response(200, json=comments_store[0])
        return httpx.Response(404)

    env = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_REPOSITORY": "acme/repo",
        "GITHUB_EVENT_PATH": str(event_file),
        "GITHUB_OUTPUT": str(gh_out),
        "GITHUB_STEP_SUMMARY": str(gh_sum),
        "INPUT_MODE": "grade-pr",
        "INPUT_GITHUB_TOKEN": "ghp_secret_grade_token",
        "INPUT_TEST_COMMAND": "pytest -q",
        "INPUT_REGRESSION_COMMAND": "pytest -q",
        "INPUT_SANDBOX": "ci_runner",
        "INPUT_FAIL_ON_NEEDS_APPROVAL": "false",
    }

    # First run creates sticky comment (POST); base already passes -> CHECKS_PASSED.
    with httpx.Client(transport=httpx.MockTransport(_gh_handler)) as gh_client:
        rc1 = run_action(
            env=env,
            sandbox=_FakeSandbox([_pass_result(), _pass_result()]),
            github_client=gh_client,
        )
    assert rc1 == 0
    assert _parse_outputs(gh_out)["verdict"] == "CHECKS_PASSED"
    assert posted_methods[1][0] == "POST"
    assert GRADE_CARD_MARKER in comments_store[0]["body"]
    assert "ghp_secret_grade_token" not in comments_store[0]["body"]
    assert Path(_parse_outputs(gh_out)["patch_path"]).is_file()

    # Second run updates existing sticky comment in place (PATCH).
    with httpx.Client(transport=httpx.MockTransport(_gh_handler)) as gh_client:
        rc2 = run_action(
            env=env,
            sandbox=_FakeSandbox([_pass_result(), _pass_result()]),
            github_client=gh_client,
        )
    assert rc2 == 0
    assert posted_methods[-1] == ("PATCH", "/repos/acme/repo/issues/comments/99")

    # HIGH-risk PR: fail-on-needs-approval false -> 0, true -> 1.
    auth_file = repo / "src" / "auth" / "tokens.py"
    subprocess.run(["git", "checkout", "main"], cwd=repo, check=True, capture_output=True)
    auth_file.parent.mkdir(parents=True, exist_ok=True)
    auth_file.write_text("def ok(ttl: int) -> bool:\n    return ttl > 0\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "auth base"], cwd=repo, check=True, capture_output=True)
    auth_base = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True
    ).strip()
    subprocess.run(["git", "checkout", "-b", "auth-pr"], cwd=repo, check=True, capture_output=True)
    auth_file.write_text("def ok(ttl: int) -> bool:\n    return ttl >= 0\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "auth fix"], cwd=repo, check=True, capture_output=True)
    auth_head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True
    ).strip()
    event_file.write_text(
        json.dumps(
            {
                "pull_request": {
                    "number": 12,
                    "base": {"sha": auth_base},
                    "head": {"sha": auth_head},
                }
            }
        ),
        encoding="utf-8",
    )

    with httpx.Client(transport=httpx.MockTransport(_gh_handler)) as gh_client:
        rc_warn = run_action(
            env=env,
            sandbox=_FakeSandbox([_pass_result(), _pass_result()]),
            github_client=gh_client,
        )
    assert rc_warn == 0

    strict_env = {**env, "INPUT_FAIL_ON_NEEDS_APPROVAL": "true"}
    with httpx.Client(transport=httpx.MockTransport(_gh_handler)) as gh_client:
        rc_strict = run_action(
            env=strict_env,
            sandbox=_FakeSandbox([_pass_result(), _pass_result()]),
            github_client=gh_client,
        )
    assert rc_strict == 1


def test_action_auto_sandbox_selection() -> None:
    from action_entrypoint import _resolve_sandbox_provider_name, parse_action_inputs

    parsed = parse_action_inputs({"GITHUB_ACTIONS": "true"})
    assert parsed.sandbox == "auto"

    # Zero-dep Python repo prefers Docker when Docker is available.
    assert (
        _resolve_sandbox_provider_name(
            "auto",
            {"src/app.py": "x = 1\n", "pyproject.toml": '[project]\nname = "a"\n'},
            ["pytest", "-q"],
            docker_available=True,
        )
        == "docker"
    )
    # Python repo with third-party runtime deps falls back to ci_runner.
    assert (
        _resolve_sandbox_provider_name(
            "auto",
            {"requirements.txt": "requests>=2.31\n"},
            ["pytest", "-q"],
            docker_available=True,
        )
        == "ci_runner"
    )
    assert (
        _resolve_sandbox_provider_name(
            "auto",
            {"backend/requirements.txt": "fastapi>=0.110\n"},
            ["pytest", "-q", "backend/tests"],
            docker_available=True,
        )
        == "ci_runner"
    )
    assert (
        _resolve_sandbox_provider_name(
            "auto",
            {
                "package.json": (
                    '{"name":"api","devDependencies":{"@cloudflare/vitest-plugin":"^1"}}'
                )
            },
            ["npx", "--no-install", "vitest", "run"],
            docker_available=True,
        )
        == "ci_runner"
    )
    # Node repo prefers Docker when available, else ci_runner.
    assert (
        _resolve_sandbox_provider_name(
            "auto",
            {"package.json": '{"name":"x"}'},
            ["npm", "test"],
            docker_available=True,
        )
        == "docker"
    )
    assert (
        _resolve_sandbox_provider_name(
            "auto",
            {"src/app.py": "x = 1\n"},
            ["pytest", "-q"],
            docker_available=False,
        )
        == "ci_runner"
    )


def test_render_grade_card_marks_unverified_report() -> None:
    from action_grade_pr import render_grade_card_markdown
    from agent.grader import GradeResult

    res = GradeResult(
        verdict="NEEDS_APPROVAL",
        status="NEEDS_APPROVAL",
        reasons=["NO_STRUCTURED_REPORT: opaque npm test"],
        targeted_passed=True,
        regression_passed=None,
        unverified_report=True,
        files_touched=["src/calc.js"],
    )
    md = render_grade_card_markdown(
        res,
        repo_id="acme/repo",
        pr_number=7,
        base_sha="1111111111111111",
        head_sha="2222222222222222",
    )
    assert "targeted=`UNVERIFIED (exit=0, no structured report)`" in md
    assert "targeted=`PASS`" not in md


def test_action_grade_pr_monorepo_workdir_and_out_of_workdir_guards(
    tmp_path: Path,
) -> None:
    import json
    import subprocess

    import httpx

    repo = tmp_path / "monorepo"
    api_dir = repo / "apps" / "api"
    (api_dir / "app").mkdir(parents=True)
    (api_dir / "tests").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "README.md").write_text("# Root\n", encoding="utf-8")
    readme = api_dir / "README.md"
    readme.write_text("# API\n", encoding="utf-8")
    (api_dir / "app" / "calc.py").write_text("def inc(x: int) -> int:\n    return x + 1\n")
    (api_dir / "tests" / "test_calc.py").write_text(
        "from app.calc import inc\n\ndef test_inc() -> None:\n    assert inc(1) == 2\n"
    )
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")

    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "config", "user.name", "CI"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
    base_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True
    ).strip()

    # PR A: docs inside apps/api/README.md -> prefix stripped to README.md -> CHECKS_PASSED
    subprocess.run(
        ["git", "checkout", "-b", "pr-sub"], cwd=repo, check=True, capture_output=True
    )
    readme.write_text("# API\n\nUpdated docs.\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "sub docs"], cwd=repo, check=True, capture_output=True)
    head_sub = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    # PR B: root README.md only -> 0 files inside apps/api -> baseline check -> CHECKS_PASSED
    subprocess.run(
        ["git", "checkout", "-b", "pr-root", "main"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    (repo / "README.md").write_text("# Root Updated\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "root docs"], cwd=repo, check=True, capture_output=True)
    head_root = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True
    ).strip()

    # PR C: apps/api/README.md + out-of-workdir workflow -> MUST escalate to NEEDS_APPROVAL
    subprocess.run(
        ["git", "checkout", "-b", "pr-wf", "main"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    readme.write_text("# API\n\nUpdated docs.\n", encoding="utf-8")
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: Hijacked CI\n", encoding="utf-8"
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "wf touch"], cwd=repo, check=True, capture_output=True)
    head_wf = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    # PR D: out-of-workdir .patchpilot.yml tamper -> MUST reject TAMPER_DETECTED
    subprocess.run(
        ["git", "checkout", "-b", "pr-pol", "main"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    (repo / ".patchpilot.yml").write_text("max_files_touched: 99\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "pol tamper"], cwd=repo, check=True, capture_output=True)
    head_pol = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    event_file = tmp_path / "event.json"
    gh_out = tmp_path / "out.txt"
    gh_sum = tmp_path / "sum.md"

    def _run_pr(head_sha: str, sb: _FakeSandbox) -> dict[str, str]:
        event_file.write_text(
            json.dumps(
                {
                    "pull_request": {
                        "number": 9,
                        "base": {"sha": base_sha},
                        "head": {"sha": head_sha},
                    }
                }
            ),
            encoding="utf-8",
        )
        gh_out.write_text("", encoding="utf-8")
        with httpx.Client(
            transport=httpx.MockTransport(
                lambda r: httpx.Response(200, json=[])
                if r.method == "GET"
                else httpx.Response(
                    201,
                    json={"id": 1, "html_url": "https://github.com/acme/repo/pull/9#issuecomment-1"},
                )
            )
        ) as gh_client:
            run_action(
                env={
                    "GITHUB_ACTIONS": "true",
                    "GITHUB_WORKSPACE": str(repo),
                    "GITHUB_REPOSITORY": "acme/repo",
                    "GITHUB_EVENT_PATH": str(event_file),
                    "GITHUB_OUTPUT": str(gh_out),
                    "GITHUB_STEP_SUMMARY": str(gh_sum),
                    "INPUT_MODE": "grade-pr",
                    "INPUT_WORKING_DIRECTORY": "apps/api",
                    "INPUT_GITHUB_TOKEN": "tok",
                    "INPUT_TEST_COMMAND": "pytest -q",
                    "INPUT_SANDBOX": "ci_runner",
                },
                sandbox=sb,
                github_client=gh_client,
            )
        return _parse_outputs(gh_out)

    out_sub = _run_pr(head_sub, _FakeSandbox([_pass_result(), _pass_result()]))
    assert out_sub["verdict"] == "CHECKS_PASSED"

    out_root = _run_pr(head_root, _FakeSandbox([_pass_result()]))
    assert out_root["verdict"] == "CHECKS_PASSED"

    out_wf = _run_pr(head_wf, _FakeSandbox([_pass_result(), _pass_result()]))
    assert out_wf["verdict"] == "NEEDS_APPROVAL"
    assert out_wf["risk_level"] == "HIGH"

    out_pol = _run_pr(head_pol, _FakeSandbox([]))
    assert out_pol["verdict"] == "REJECTED"
    assert out_pol["status"] == "TAMPER_DETECTED"


def test_action_grade_pr_recovers_from_shallow_depth1_checkout(tmp_path: Path) -> None:
    import json
    import subprocess

    from action_grade_pr import extract_pr_context

    upstream = tmp_path / "upstream"
    upstream.mkdir()
    (upstream / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "init", "-b", "main"], cwd=upstream, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "ci@example.com"],
        cwd=upstream,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "CI"], cwd=upstream, check=True, capture_output=True
    )
    subprocess.run(["git", "add", "."], cwd=upstream, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=upstream, check=True, capture_output=True)
    base_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=upstream, text=True
    ).strip()

    subprocess.run(["git", "checkout", "-b", "feat"], cwd=upstream, check=True, capture_output=True)
    (upstream / "app.py").write_text("x = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=upstream, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "feat"], cwd=upstream, check=True, capture_output=True)
    head_sha = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=upstream, text=True
    ).strip()

    # Shallow depth=1 clone lacking merge-base history between base_sha and head_sha.
    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "--depth=1", f"file://{upstream}", str(shallow)],
        check=True,
        capture_output=True,
    )
    event_file = tmp_path / "event.json"
    event_file.write_text(
        json.dumps(
            {"pull_request": {"number": 4, "base": {"sha": base_sha}, "head": {"sha": head_sha}}}
        ),
        encoding="utf-8",
    )

    ctx = extract_pr_context(
        env={"GITHUB_EVENT_PATH": str(event_file)},
        working_dir=shallow,
        repo_slug="acme/repo",
        github_token=None,
    )
    assert "-x = 1" in ctx.diff
    assert "+x = 2" in ctx.diff
    assert ctx.base_workspace_files["app.py"] == "x = 1\n"


def test_action_grade_pr_seeds_base_archive_for_binaries_and_siblings(tmp_path: Path) -> None:
    import json
    import subprocess

    from action_entrypoint import _write_github_outputs, _write_step_summary
    from action_grade_pr import execute_grade_pr

    repo = tmp_path / "mono"
    (repo / "backend" / "src").mkdir(parents=True)
    (repo / "backend" / "tests").mkdir(parents=True)
    (repo / "backend" / "data").mkdir(parents=True)
    (repo / "web" / "src").mkdir(parents=True)
    (repo / "backend" / "src" / "mod.py").write_text("VAL = 1\n", encoding="utf-8")
    (repo / "backend" / "tests" / "test_mod.py").write_text(
        "def test_ok() -> None:\n    assert True\n", encoding="utf-8"
    )
    (repo / "backend" / "data" / "analytics.db").write_bytes(b"\x00BINARY_DB")
    (repo / "web" / "src" / "helper.ts").write_text("export const h = 1;\n", encoding="utf-8")

    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    subprocess.run(["git", "checkout", "-b", "feat"], cwd=repo, check=True, capture_output=True)
    (repo / "backend" / "src" / "mod.py").write_text("VAL = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "feat"], cwd=repo, check=True, capture_output=True)
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    event_file = tmp_path / "event.json"
    event_file.write_text(
        json.dumps(
            {"pull_request": {"number": 5, "base": {"sha": base_sha}, "head": {"sha": head_sha}}}
        ),
        encoding="utf-8",
    )

    class _SeedCapturingSandbox(_FakeSandbox):
        def __init__(self, results: list[ExecutionResult]) -> None:
            super().__init__(results)
            self.seed_calls: list[Path | None] = []
            self.observed_db: bool = False
            self.observed_sibling: bool = False

        def set_seed_repo_dir(self, seed_repo_dir: Path | None) -> None:
            self.seed_calls.append(seed_repo_dir)
            if seed_repo_dir is not None:
                self.observed_db = (
                    seed_repo_dir / "backend" / "data" / "analytics.db"
                ).is_file()
                self.observed_sibling = (
                    seed_repo_dir / "web" / "src" / "helper.ts"
                ).is_file()

    sandbox = _SeedCapturingSandbox([_pass_result(), _pass_result()])
    rc = execute_grade_pr(
        env={"GITHUB_EVENT_PATH": str(event_file)},
        working_dir=repo / "backend",
        repo_slug="",
        test_command="pytest -q",
        regression_command="",
        sandbox=sandbox,
        sandbox_provider_name="ci_runner",
        flaky_check=False,
        fail_on_needs_approval=False,
        pr_number_override="5",
        github_token=None,
        signing_private_key=None,
        timeout_seconds=30,
        router=None,
        github_output=tmp_path / "out.txt",
        github_step_summary=tmp_path / "sum.md",
        write_outputs_fn=_write_github_outputs,
        write_summary_fn=_write_step_summary,
    )
    assert rc == 0
    assert sandbox.observed_db is True
    assert sandbox.observed_sibling is True
    assert len(sandbox.seed_calls) == 2
    assert sandbox.seed_calls[0] is not None
    assert sandbox.seed_calls[1] is None
    assert not sandbox.seed_calls[0].exists()


def test_action_grade_pr_logs_bounded_diagnostic_tails_on_rejection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import json
    import subprocess

    from action_entrypoint import _write_github_outputs, _write_step_summary
    from action_grade_pr import execute_grade_pr

    repo = _setup_repo(tmp_path, "src/app.py")
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    subprocess.run(["git", "checkout", "-b", "feat"], cwd=repo, check=True, capture_output=True)
    (repo / "src" / "app.py").write_text("def calc() -> int:\n    return 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "feat"], cwd=repo, check=True, capture_output=True)
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    event_file = tmp_path / "event.json"
    event_file.write_text(
        json.dumps(
            {"pull_request": {"number": 8, "base": {"sha": base_sha}, "head": {"sha": head_sha}}}
        ),
        encoding="utf-8",
    )

    noisy_err = "\n".join(f"err_line_{i:02d}" for i in range(40))
    failing_res = ExecutionResult(
        command=["pytest", "-q"],
        exit_code=1,
        stdout="",
        stderr=noisy_err,
        timed_out=False,
        duration_seconds=0.1,
    )
    rc = execute_grade_pr(
        env={"GITHUB_EVENT_PATH": str(event_file)},
        working_dir=repo,
        repo_slug="",
        test_command="pytest -q",
        regression_command="",
        sandbox=_FakeSandbox([_pass_result(), failing_res]),
        sandbox_provider_name="ci_runner",
        flaky_check=False,
        fail_on_needs_approval=False,
        pr_number_override="8",
        github_token=None,
        signing_private_key=None,
        timeout_seconds=30,
        router=None,
        github_output=tmp_path / "out.txt",
        github_step_summary=tmp_path / "sum.md",
        write_outputs_fn=_write_github_outputs,
        write_summary_fn=_write_step_summary,
    )
    assert rc == 1
    captured_err = capsys.readouterr().err
    assert "--- verification.stderr ---" in captured_err
    assert "err_line_39" in captured_err
    assert "err_line_14" not in captured_err


