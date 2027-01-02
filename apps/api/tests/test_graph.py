from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TypeVar

from pydantic import BaseModel

from agent.graph import BudgetConfig, run_remediation
from agent.router import LLMResponse
from agent.schemas import (
    AuditLLMOutput,
    FailureReport,
    FileEdit,
    LLMUsageRecord,
    ModelTask,
    PatchProposal,
    RunStatus,
    TriageResult,
)
from agent.test_reports import TestReportSummary
from integrations.proof_bundle import verify_proof_bundle
from sandbox.base import ExecutionResult, SandboxProvider

TModel = TypeVar("TModel", bound=BaseModel)


class MockClock:
    def __init__(self, step: float = 0.0) -> None:
        self.now = 0.0
        self._step = step

    def __call__(self) -> float:
        val = self.now
        self.now += self._step
        return val


class FakeRouter:
    def __init__(
        self,
        *,
        triage: TriageResult,
        patches: list[PatchProposal],
        audit: AuditLLMOutput | None = None,
    ) -> None:
        self._triage = triage
        self._patches = list(patches)
        self._audit = audit or AuditLLMOutput(approved=True, severity="LOW", findings=[])
        self.triage_calls = 0
        self.patch_calls = 0
        self.audit_calls = 0
        self.patch_prompts: list[str] = []

    def generate_structured(
        self,
        task: ModelTask,
        *,
        system_instruction: str,
        prompt: str,
        schema: type[TModel],
        deadline: float | None = None,
    ) -> LLMResponse[TModel]:
        del system_instruction, deadline
        if task == ModelTask.TRIAGE:
            self.triage_calls += 1
            parsed: BaseModel = self._triage
        elif task == ModelTask.AUDIT:
            self.audit_calls += 1
            parsed = self._audit
        else:
            self.patch_calls += 1
            self.patch_prompts.append(prompt)
            parsed = self._patches.pop(0) if self._patches else PatchProposal(
                rationale="fallback",
                edits=[FileEdit(path="src/billing.py", updated_content="def f(): return 0\n")],
            )
        return LLMResponse(
            parsed=schema.model_validate(parsed.model_dump()),
            usage=LLMUsageRecord(task=task, provider="mock", model="mock-model", attempts=1),
        )


class FakeSandbox(SandboxProvider):
    def __init__(self, results: list[ExecutionResult]) -> None:
        self._results = list(results)
        self.calls: list[tuple[dict[str, str], list[str]]] = []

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
        del timeout_seconds, env
        self.calls.append((dict(files), list(command)))
        return self._results.pop(0)


def _sample_report() -> FailureReport:
    return FailureReport(
        fixture_id="sample_bug_01",
        raw_trace="FAILED tests/test_billing.py::test_total - AssertionError: assert 4800 == 5599",
        failing_test_hint="tests/test_billing.py::test_total",
        expected_exception_hint="AssertionError",
    )


def _sample_triage() -> TriageResult:
    return TriageResult(
        exception_type="AssertionError",
        error_message_snippet="assert 4800 == 5599",
        failing_test_id="tests/test_billing.py::test_total",
        suspected_files=["src/billing.py"],
        summary="Free shipping check uses pre-discount subtotal.",
    )


def _sample_files() -> dict[str, str]:
    return {
        "src/billing.py": "def total(x: int) -> int:\n    return x\n",
        "tests/test_billing.py": (
            "from src.billing import total\n\ndef test_total(): assert total(1) == 2\n"
        ),
    }


def _repro_failure() -> ExecutionResult:
    return ExecutionResult(
        command=["pytest", "-q", "tests/test_billing.py::test_total"],
        exit_code=1,
        stdout="FAILED tests/test_billing.py::test_total - AssertionError: assert 4800 == 5599\n",
        stderr="",
        timed_out=False,
        duration_seconds=0.5,
        test_report=TestReportSummary(
            format="junit_xml",
            total=1,
            passed=0,
            failed=1,
            errors=0,
            skipped=0,
            failed_ids=("tests.test_billing::test_total",),
        ),
    )


def _verify_fail(msg: str = "still failing AssertionError") -> ExecutionResult:
    return ExecutionResult(
        command=["pytest", "-q"],
        exit_code=1,
        stdout=f"{msg}\n",
        stderr="",
        timed_out=False,
        duration_seconds=0.5,
        test_report=TestReportSummary(
            format="junit_xml",
            total=1,
            passed=0,
            failed=1,
            errors=0,
            skipped=0,
            failed_ids=("tests.test_billing::test_total",),
        ),
    )


def _verify_pass() -> ExecutionResult:
    return ExecutionResult(
        command=["pytest", "-q"],
        exit_code=0,
        stdout="3 passed in 0.02s\n",
        stderr="",
        timed_out=False,
        duration_seconds=0.5,
        test_report=TestReportSummary(
            format="junit_xml",
            total=1,
            passed=1,
            failed=0,
            errors=0,
            skipped=0,
            passed_ids=("tests.test_billing::test_total",),
        ),
    )


def test_happy_path_reproduces_patches_and_verifies() -> None:
    files = _sample_files()
    original_billing = files["src/billing.py"]
    router = FakeRouter(
        triage=_sample_triage(),
        patches=[
            PatchProposal(
                rationale="Add 1 to total",
                edits=[
                    FileEdit(
                        path="src/billing.py",
                        updated_content="def total(x: int) -> int:\n    return x + 1\n",
                    )
                ],
            )
        ],
    )
    sandbox = FakeSandbox([_repro_failure(), _verify_pass()])

    result = run_remediation(
        report=_sample_report(),
        workspace_files=files,
        router=router,
        sandbox=sandbox,
        budget=BudgetConfig(max_steps=11, max_patch_retries=3, max_wall_clock_seconds=120.0),
    )

    assert result.status == RunStatus.READY_FOR_PR
    assert result.steps == 7
    assert result.patch_attempts == 1
    assert result.risk_assessment is not None
    assert result.risk_assessment.level.value == "LOW"
    assert result.audit_verdict is not None
    assert result.audit_verdict.approved is True
    assert result.proof_bundle is not None
    assert verify_proof_bundle(result.proof_bundle) is True
    assert result.proof_bundle.budget.steps_used == 7
    assert router.triage_calls == 1
    assert router.patch_calls == 1
    assert router.audit_calls == 1
    assert "-    return x" in result.final_diff
    assert "+    return x + 1" in result.final_diff
    assert files["src/billing.py"] == original_billing
    assert sandbox.calls[0][1] == ["pytest", "-q", "tests/test_billing.py::test_total"]
    assert sandbox.calls[1][1] == ["pytest", "-q"]


def test_retry_passes_previous_failure_feedback_to_second_patch() -> None:
    router = FakeRouter(
        triage=_sample_triage(),
        patches=[
            PatchProposal(
                rationale="First attempt",
                edits=[
                    FileEdit(
                        path="src/billing.py",
                        updated_content="def total(x: int) -> int:\n    return x + 2\n",
                    )
                ],
            ),
            PatchProposal(
                rationale="Second attempt",
                edits=[
                    FileEdit(
                        path="src/billing.py",
                        updated_content="def total(x: int) -> int:\n    return x + 1\n",
                    )
                ],
            ),
        ],
    )
    sandbox = FakeSandbox(
        [_repro_failure(), _verify_fail("assert 3 == 2"), _verify_pass()]
    )

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
    )

    assert result.status == RunStatus.READY_FOR_PR
    assert result.steps == 9
    assert result.patch_attempts == 2
    assert len(result.history) == 2
    assert "assert 3 == 2" in router.patch_prompts[1]


def test_reproduce_before_fix_aborts_when_tests_pass() -> None:
    router = FakeRouter(triage=_sample_triage(), patches=[])
    sandbox = FakeSandbox([_verify_pass()])

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
    )

    assert result.status == RunStatus.REPRODUCTION_FAILED
    assert router.patch_calls == 0
    assert result.steps == 3
    assert result.patch_attempts == 0


def test_reproduce_before_fix_aborts_on_wrong_exception() -> None:
    router = FakeRouter(triage=_sample_triage(), patches=[])
    wrong_err = ExecutionResult(
        command=["pytest", "-q", "tests/test_billing.py::test_total"],
        exit_code=2,
        stdout="ImportError: cannot import name 'total'\n",
        stderr="",
        timed_out=False,
        duration_seconds=0.3,
    )
    sandbox = FakeSandbox([wrong_err])

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
    )

    assert result.status == RunStatus.REPRODUCTION_FAILED
    assert router.patch_calls == 0
    assert result.abort_reason is not None
    assert "AssertionError" in result.abort_reason


def test_reproduce_before_fix_aborts_on_timeout() -> None:
    router = FakeRouter(triage=_sample_triage(), patches=[])
    timed_out = ExecutionResult(
        command=["pytest", "-q", "tests/test_billing.py::test_total"],
        exit_code=124,
        stdout="",
        stderr="",
        timed_out=True,
        duration_seconds=60.0,
    )
    sandbox = FakeSandbox([timed_out])

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
    )

    assert result.status == RunStatus.REPRODUCTION_FAILED
    assert router.patch_calls == 0


def test_default_max_steps_11_allows_all_3_patch_verify_audit_cycles() -> None:
    router = FakeRouter(triage=_sample_triage(), patches=[])
    sandbox = FakeSandbox(
        [_repro_failure(), _verify_fail(), _verify_fail(), _verify_fail()]
    )

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
        budget=BudgetConfig(max_steps=11, max_patch_retries=3, max_wall_clock_seconds=120.0),
    )

    assert result.status == RunStatus.MAX_RETRIES_EXCEEDED
    assert result.steps == 9
    assert result.patch_attempts == 3
    assert router.patch_calls == 3


def test_patch_precheck_aborts_without_wasting_call_when_fewer_than_4_steps_remain() -> None:
    router = FakeRouter(triage=_sample_triage(), patches=[])
    sandbox = FakeSandbox([_repro_failure(), _verify_fail(), _verify_fail()])

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
        budget=BudgetConfig(max_steps=10, max_patch_retries=3, max_wall_clock_seconds=120.0),
    )

    assert result.status == RunStatus.BUDGET_EXCEEDED
    assert result.steps == 7
    assert result.patch_attempts == 2
    assert router.patch_calls == 2


def test_high_risk_verified_patch_pauses_at_awaiting_approval() -> None:
    files = {
        "src/auth/login.py": "def check() -> bool:\n    return False\n",
        "tests/test_login.py": "def test_check(): assert True\n",
    }
    report = FailureReport(
        fixture_id="auth_bug",
        raw_trace="FAILED tests/test_login.py::test_check - AssertionError",
        failing_test_hint="tests/test_login.py::test_check",
        expected_exception_hint="AssertionError",
    )
    triage = TriageResult(
        exception_type="AssertionError",
        error_message_snippet="AssertionError",
        failing_test_id="tests/test_login.py::test_check",
        suspected_files=["src/auth/login.py"],
        summary="Auth check bug",
    )
    router = FakeRouter(
        triage=triage,
        patches=[
            PatchProposal(
                rationale="Fix auth check",
                edits=[
                    FileEdit(
                        path="src/auth/login.py",
                        updated_content="def check() -> bool:\n    return True\n",
                    )
                ],
            )
        ],
    )
    sandbox = FakeSandbox(
        [
            ExecutionResult(
                command=["pytest", "-q", "tests/test_login.py::test_check"],
                exit_code=1,
                stdout="FAILED tests/test_login.py::test_check - AssertionError\n",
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
                    failed_ids=("tests.test_billing::test_total",),
                ),
            ),
            _verify_pass(),
        ]
    )
    events: list[str] = []
    result = run_remediation(
        report=report,
        workspace_files=files,
        router=router,
        sandbox=sandbox,
        on_event=lambda ev, _payload: events.append(ev),
    )

    assert result.status == RunStatus.AWAITING_APPROVAL
    assert result.steps == 7
    assert result.risk_assessment is not None
    assert result.risk_assessment.level.value == "HIGH"
    assert "risk_gate.evaluated" in events


def test_wall_clock_budget_aborts_cleanly() -> None:
    clock = MockClock(step=35.0)
    router = FakeRouter(triage=_sample_triage(), patches=[])
    sandbox = FakeSandbox([_repro_failure(), _verify_fail()])

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
        budget=BudgetConfig(max_steps=11, max_patch_retries=3, max_wall_clock_seconds=120.0),
        clock=clock,
    )

    assert result.status == RunStatus.BUDGET_EXCEEDED
    assert result.abort_reason is not None
    assert "Wall-clock" in result.abort_reason


def test_rejects_edits_to_test_files() -> None:
    router = FakeRouter(
        triage=_sample_triage(),
        patches=[
            PatchProposal(
                rationale="Cheat by editing test",
                edits=[
                    FileEdit(
                        path="tests/test_billing.py",
                        updated_content="def test_total(): assert True\n",
                    )
                ],
            )
        ],
    )
    sandbox = FakeSandbox([_repro_failure()])

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
    )

    assert result.status == RunStatus.PATCH_FAILED
    assert result.abort_reason is not None
    assert "Refusing to modify test file" in result.abort_reason
    assert len(sandbox.calls) == 1


def test_flaky_test_guard_aborts_with_zero_patch_calls() -> None:
    router = FakeRouter(triage=_sample_triage(), patches=[])
    sandbox = FakeSandbox([_repro_failure(), _verify_pass()])

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
        flaky_check=True,
    )

    assert result.status == RunStatus.FLAKY_TEST
    assert router.patch_calls == 0
    assert result.steps == 3
    assert result.reproduction is not None
    assert result.reproduction.flaky_checks_passed == 0
    assert len(sandbox.calls) == 2


def test_flaky_test_guard_aborts_on_different_second_exception() -> None:
    router = FakeRouter(triage=_sample_triage(), patches=[])
    different_err = ExecutionResult(
        command=["pytest", "-q", "tests/test_billing.py::test_total"],
        exit_code=1,
        stdout="FAILED tests/test_billing.py::test_total - RuntimeError: transient\n",
        stderr="",
        timed_out=False,
        duration_seconds=0.2,
    )
    files = _sample_files()
    files[".patchpilot.yml"] = "flaky_check_runs: 2\n"
    sandbox = FakeSandbox([_repro_failure(), different_err])

    result = run_remediation(
        report=_sample_report(),
        workspace_files=files,
        router=router,
        sandbox=sandbox,
    )

    assert result.status == RunStatus.FLAKY_TEST
    assert router.patch_calls == 0
    assert result.abort_reason is not None
    assert "different error" in result.abort_reason


def test_policy_max_retries_and_invalid_policy_fail_closed_to_approval() -> None:
    # max_retries=1 stops after 1 failed attempt with MAX_RETRIES_EXCEEDED.
    files_retries = _sample_files()
    files_retries[".patchpilot.yml"] = "max_retries: 1\n"
    router_retries = FakeRouter(triage=_sample_triage(), patches=[])
    sandbox_retries = FakeSandbox([_repro_failure(), _verify_fail()])

    res_retries = run_remediation(
        report=_sample_report(),
        workspace_files=files_retries,
        router=router_retries,
        sandbox=sandbox_retries,
    )
    assert res_retries.status == RunStatus.MAX_RETRIES_EXCEEDED
    assert res_retries.patch_attempts == 1
    assert router_retries.patch_calls == 1

    # Invalid .patchpilot.yml still produces a verified fix, but escalates to AWAITING_APPROVAL.
    files_bad = _sample_files()
    files_bad[".patchpilot.yml"] = "unknown_key: 123\n"
    router_bad = FakeRouter(
        triage=_sample_triage(),
        patches=[
            PatchProposal(
                rationale="Fix total",
                edits=[
                    FileEdit(
                        path="src/billing.py",
                        updated_content="def total(x: int) -> int:\n    return x + 1\n",
                    )
                ],
            )
        ],
    )
    sandbox_bad = FakeSandbox([_repro_failure(), _verify_pass()])

    res_bad = run_remediation(
        report=_sample_report(),
        workspace_files=files_bad,
        router=router_bad,
        sandbox=sandbox_bad,
    )
    assert res_bad.status == RunStatus.AWAITING_APPROVAL
    assert res_bad.policy_source == "defaults"
    assert res_bad.risk_assessment is not None
    assert res_bad.risk_assessment.level.value == "HIGH"
    assert any("unknown_key" in r for r in res_bad.risk_assessment.reasons)
    assert res_bad.proof_bundle is not None
    assert verify_proof_bundle(res_bad.proof_bundle) is True


def test_custom_verify_command_overrides_default_in_verify_and_proof() -> None:
    custom_cmd = ["pytest", "-q", "-m", "not slow"]
    router = FakeRouter(
        triage=_sample_triage(),
        patches=[
            PatchProposal(
                rationale="Fix total",
                edits=[
                    FileEdit(
                        path="src/billing.py",
                        updated_content="def total(x: int) -> int:\n    return x + 1\n",
                    )
                ],
            )
        ],
    )
    sandbox = FakeSandbox([_repro_failure(), _verify_pass()])

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
        verify_command=custom_cmd,
    )
    assert result.status == RunStatus.READY_FOR_PR
    assert sandbox.calls[-1][1] == custom_cmd
    assert result.proof_bundle is not None
    assert result.proof_bundle.verification.command == custom_cmd


def test_stage_2_regression_failure_triggers_retry_and_passes_once_fixed() -> None:
    targeted_cmd = ["pytest", "-q", "tests/test_billing.py"]
    regression_cmd = ["pytest", "-q"]
    reg_fail = ExecutionResult(
        command=regression_cmd,
        exit_code=1,
        stdout="FAILED tests/test_tax.py::test_tax - AssertionError: tax broke\n",
        stderr="",
        timed_out=False,
        duration_seconds=0.2,
    )
    reg_pass = ExecutionResult(
        command=regression_cmd,
        exit_code=0,
        stdout="10 passed\n",
        stderr="",
        timed_out=False,
        duration_seconds=0.2,
        test_report=TestReportSummary(
            format="junit_xml",
            total=10,
            passed=10,
            failed=0,
            errors=0,
            skipped=0,
            passed_ids=(
                "tests.test_billing::test_total",
                *(f"tests.test_tax::test_{i}" for i in range(9)),
            ),
        ),
    )
    router = FakeRouter(
        triage=_sample_triage(),
        patches=[
            PatchProposal(
                rationale="Fix billing only (breaks tax)",
                edits=[
                    FileEdit(
                        path="src/billing.py",
                        updated_content="def total(x: int) -> int:\n    return x + 1\n",
                    )
                ],
            ),
            PatchProposal(
                rationale="Fix billing while keeping tax intact",
                edits=[
                    FileEdit(
                        path="src/billing.py",
                        updated_content="def total(x: int) -> int:\n    return x + 2\n",
                    )
                ],
            ),
        ],
    )
    sandbox = FakeSandbox(
        [
            _repro_failure(),
            _verify_pass(),
            reg_fail,
            _verify_pass(),
            reg_pass,
        ]
    )

    result = run_remediation(
        report=_sample_report(),
        workspace_files=_sample_files(),
        router=router,
        sandbox=sandbox,
        verify_command=targeted_cmd,
        regression_command=regression_cmd,
    )
    assert result.status == RunStatus.READY_FOR_PR
    assert result.patch_attempts == 2
    assert router.patch_calls == 2
    # Attempt 2 prompt received the regression failure tail!
    assert "Full-suite regression verification FAILED" in router.patch_prompts[1]
    assert "test_tax" in router.patch_prompts[1]
    assert result.verification is not None
    assert result.verification.regression_passed is True
    assert result.proof_bundle is not None
    assert result.proof_bundle.reproduction.regression_passed is True
    assert result.proof_bundle.reproduction.regression_command == regression_cmd
    assert verify_proof_bundle(result.proof_bundle) is True
