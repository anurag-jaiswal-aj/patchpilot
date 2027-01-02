from __future__ import annotations

import base64
import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from agent.grader import grade_external_patch
from agent.policy import RepoPolicy
from agent.schemas import ProofBundle
from agent.test_reports import TestReportSummary
from cli import main as cli_main
from integrations.proof_bundle import (
    derive_public_key_info,
    verify_proof_bundle,
    verify_proof_signature,
)
from sandbox.base import ExecutionResult, SandboxProvider


class _ScriptedSandbox(SandboxProvider):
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


def _exec_fail(cmd: list[str], out: str = "FAILED test_a") -> ExecutionResult:
    return ExecutionResult(
        command=cmd,
        exit_code=1,
        stdout=out,
        stderr="",
        timed_out=False,
        duration_seconds=0.1,
        network_disabled=True,
        test_report=TestReportSummary(
            format="junit_xml",
            total=1,
            passed=0,
            failed=1,
            errors=0,
            skipped=0,
            failed_ids=("test_suite::test_a",),
        ),
    )


def _exec_pass(cmd: list[str], out: str = "1 passed") -> ExecutionResult:
    return ExecutionResult(
        command=cmd,
        exit_code=0,
        stdout=out,
        stderr="",
        timed_out=False,
        duration_seconds=0.1,
        network_disabled=True,
        test_report=TestReportSummary(
            format="junit_xml",
            total=1,
            passed=1,
            failed=0,
            errors=0,
            skipped=0,
            passed_ids=("test_suite::test_a",),
        ),
    )


_GOOD_DIFF = """--- a/src/calc.py
+++ b/src/calc.py
@@ -1,2 +1,2 @@
 def add(a: int, b: int) -> int:
-    return a - b
+    return a + b
"""

_AUTH_DIFF = """--- a/src/auth/tokens.py
+++ b/src/auth/tokens.py
@@ -1,2 +1,2 @@
 def check(ttl: int) -> bool:
-    return ttl > 0
+    return ttl >= 0
"""

_PY_TEST_TAMPER_DIFF = """--- a/tests/test_calc.py
+++ b/tests/test_calc.py
@@ -1,2 +1,2 @@
 def test_add() -> None:
-    assert False
+    assert True
"""

_TS_TEST_TAMPER_DIFF = """--- a/src/calc.test.ts
+++ b/src/calc.test.ts
@@ -1,1 +1,1 @@
-expect(1).toBe(2);
+expect(1).toBe(1);
"""


def test_grade_good_external_patch_safe_to_merge_with_signed_proof() -> None:
    seed = base64.b64encode(os.urandom(32)).decode("ascii")
    pub_key = derive_public_key_info(seed)["public_key"]
    ws = {
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
        "tests/test_calc.py": "def test_add() -> None:\n    assert False\n",
    }
    sb = _ScriptedSandbox(
        [
            _exec_fail(["pytest", "-q", "tests/test_calc.py"]),
            _exec_fail(["pytest", "-q", "tests/test_calc.py"]),
            _exec_pass(["pytest", "-q", "tests/test_calc.py"]),
            _exec_pass(["pytest", "-q"], out="12 passed"),
        ]
    )
    res = grade_external_patch(
        workspace_files=ws,
        patch_diff=_GOOD_DIFF,
        test_command="pytest -q tests/test_calc.py",
        regression_command="pytest -q",
        sandbox=sb,
        flaky_check=True,
        signing_private_key=seed,
    )
    assert res.verdict == "CHECKS_PASSED"
    assert res.status == "CHECKS_PASSED"
    assert res.targeted_passed is True
    assert res.regression_passed is True
    assert res.files_touched == ["src/calc.py"]
    assert res.proof_bundle is not None
    assert verify_proof_bundle(res.proof_bundle) is True
    assert res.proof_bundle.reproduction.regression_passed is True
    assert res.proof_bundle.reproduction.regression_command == ["pytest", "-q"]
    ok, _ = verify_proof_signature(res.proof_bundle, expected_public_key_b64=pub_key)
    assert ok is True
    # Confirm host workspace dict was not mutated.
    assert "return a - b" in ws["src/calc.py"]
    assert "return a + b" in sb.calls[2][0]["src/calc.py"]


def test_grade_regression_inducing_external_patch_rejected() -> None:
    ws = {
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
        "tests/test_calc.py": "def test_add() -> None:\n    assert False\n",
    }
    sb = _ScriptedSandbox(
        [
            _exec_fail(["pytest", "-q", "tests/test_calc.py"]),
            _exec_pass(["pytest", "-q", "tests/test_calc.py"]),
            _exec_fail(["pytest", "-q"], out="FAILED tests/test_other.py::test_mul"),
        ]
    )
    res = grade_external_patch(
        workspace_files=ws,
        patch_diff=_GOOD_DIFF,
        test_command="pytest -q tests/test_calc.py",
        regression_command="pytest -q",
        sandbox=sb,
        flaky_check=False,
    )
    assert res.verdict == "REJECTED"
    assert res.status == "REGRESSION_FAILED"
    assert res.targeted_passed is True
    assert res.regression_passed is False
    assert res.proof_bundle is not None
    assert res.proof_bundle.reproduction.regression_passed is False
    assert verify_proof_bundle(res.proof_bundle) is True


def test_grade_tamper_and_policy_violations_rejected_before_sandbox() -> None:
    py_ws = {
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
        "tests/test_calc.py": "def test_add() -> None:\n    assert False\n",
    }
    sb_py = _ScriptedSandbox([])
    res_py = grade_external_patch(
        workspace_files=py_ws,
        patch_diff=_PY_TEST_TAMPER_DIFF,
        test_command="pytest -q",
        sandbox=sb_py,
    )
    assert res_py.verdict == "REJECTED"
    assert res_py.status == "TAMPER_DETECTED"
    assert sb_py.calls == []

    ts_ws = {
        "package.json": json.dumps({"name": "demo", "devDependencies": {"vitest": "^2.0.0"}}),
        "src/calc.ts": "export const x = 1;\n",
        "src/calc.test.ts": "expect(1).toBe(2);\n",
    }
    sb_ts = _ScriptedSandbox([])
    res_ts = grade_external_patch(
        workspace_files=ts_ws,
        patch_diff=_TS_TEST_TAMPER_DIFF,
        test_command="npx --no-install vitest run",
        sandbox=sb_ts,
    )
    assert res_ts.verdict == "REJECTED"
    assert res_ts.status == "TAMPER_DETECTED"
    assert sb_ts.calls == []

    # Forbidden path from .patchpilot.yml -> POLICY_VIOLATION.
    pol_ws = {
        **py_ws,
        ".patchpilot.yml": "forbidden_paths:\n  - 'src/calc.py'\n",
    }
    res_pol = grade_external_patch(
        workspace_files=pol_ws,
        patch_diff=_GOOD_DIFF,
        test_command="pytest -q",
        sandbox=_ScriptedSandbox([]),
    )
    assert res_pol.verdict == "REJECTED"
    assert res_pol.status == "POLICY_VIOLATION"

    # Reject shell injection in regression_command policy field.
    with pytest.raises(ValueError):
        RepoPolicy(regression_command="pytest -q; rm -rf /")


def test_grade_high_risk_auth_path_needs_approval_and_cli_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    (repo / "src" / "auth").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "auth" / "tokens.py").write_text(
        "def check(ttl: int) -> bool:\n    return ttl > 0\n", encoding="utf-8"
    )
    (repo / "tests" / "test_tokens.py").write_text(
        "def test_check() -> None:\n    assert True\n", encoding="utf-8"
    )
    diff_file = tmp_path / "auth.diff"
    diff_file.write_text(_AUTH_DIFF, encoding="utf-8")
    out_proof = tmp_path / "proof.json"

    fake_sb = _ScriptedSandbox(
        [
            _exec_fail(["pytest", "-q", "tests/test_tokens.py"]),
            _exec_pass(["pytest", "-q", "tests/test_tokens.py"]),
        ]
    )
    monkeypatch.setattr("cli.build_sandbox_provider", lambda *_a, **_kw: fake_sb)
    rc = cli_main(
        [
            "grade-patch",
            "--repo",
            str(repo),
            "--diff",
            str(diff_file),
            "--test-cmd",
            "pytest -q tests/test_tokens.py",
            "--no-flaky-check",
            "--out-proof",
            str(out_proof),
        ]
    )
    assert rc == 2
    assert out_proof.is_file()
    bundle = ProofBundle.model_validate_json(out_proof.read_text(encoding="utf-8"))
    assert verify_proof_bundle(bundle) is True
    assert bundle.policy.risk_level.value == "HIGH"


def test_legacy_proof_bundle_hash_unchanged_with_regression_fields_none() -> None:
    legacy_payload = {
        "bundle_version": "1.0",
        "bundle_sha256": "16893aa9027f58a728856c3ab511525f04edd88ec56534bbc758fb892b77584b",
        "reproduction": {
            "command": [
                "pytest",
                "-q",
                "tests/test_billing.py::test_free_shipping_uses_discounted_subtotal_and_floors_coupon",
            ],
            "exit_code": 1,
            "matched_exception": True,
            "sandbox_provider": "docker",
            "network_disabled": True,
            "flaky_checks_passed": 1,
        },
        "verification": {
            "command": ["pytest", "-q"],
            "exit_code": 0,
            "diff_sha256": "b9a04d5e2d0f7b31cbc3b3f21f8d53ec65e2a19c8e3d2ab586a1735573b69151",
            "files_touched": ["src/billing.py"],
            "lines_added": 3,
            "lines_deleted": 3,
        },
        "policy": {
            "source": "defaults",
            "policy_sha256": "2804a3035b3c020bc32c41ef48403088fdb9d7ee92524164097ac93b4e3bea3c",
            "risk_level": "LOW",
            "risk_reasons": [],
        },
        "audit": {
            "approved": True,
            "severity": "LOW",
            "findings": [],
            "auditor_provider": "groq",
            "auditor_model": "openai/gpt-oss-120b",
            "skipped": False,
            "skip_reason": None,
        },
        "budget": {
            "steps_used": 7,
            "max_steps": 11,
            "patch_attempts": 1,
            "elapsed_seconds": 5.42,
            "total_input_tokens": 2097,
            "total_output_tokens": 714,
            "estimated_cost_usd": 0.000535,
        },
    }
    bundle = ProofBundle.model_validate(legacy_payload)
    assert bundle.reproduction.regression_command is None
    assert bundle.reproduction.regression_passed is None
    assert verify_proof_bundle(bundle) is True


def test_grade_allow_passing_baseline_for_normal_prs() -> None:
    ws = {
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
        "tests/test_calc.py": "def test_add() -> None:\n    assert True\n",
    }
    # Without allow_passing_baseline, passing base is rejected.
    sb_strict = _ScriptedSandbox([_exec_pass(["pytest", "-q"])])
    res_strict = grade_external_patch(
        workspace_files=ws,
        patch_diff=_GOOD_DIFF,
        test_command="pytest -q",
        sandbox=sb_strict,
        allow_passing_baseline=False,
    )
    assert res_strict.verdict == "REJECTED"
    assert res_strict.status == "REPRODUCTION_FAILED"

    # With allow_passing_baseline=True, runs full Stage 1 + Stage 2 verification + risk gate.
    sb_pr = _ScriptedSandbox(
        [
            _exec_pass(["pytest", "-q", "tests/test_calc.py"]),
            _exec_pass(["pytest", "-q"]),
            _exec_pass(["pytest", "-q", "tests/test_calc.py"]),
            _exec_pass(["pytest", "-q"]),
        ]
    )
    res_pr = grade_external_patch(
        workspace_files=ws,
        patch_diff=_GOOD_DIFF,
        test_command="pytest -q tests/test_calc.py",
        regression_command="pytest -q",
        sandbox=sb_pr,
        allow_passing_baseline=True,
    )
    assert res_pr.verdict == "CHECKS_PASSED"
    assert res_pr.targeted_passed is True
    assert res_pr.regression_passed is True
    assert res_pr.proof_bundle is not None
    assert res_pr.proof_bundle.reproduction.exit_code == 0
    assert verify_proof_bundle(res_pr.proof_bundle) is True


def test_grade_unverified_report_exposed_on_result() -> None:
    import json

    from sandbox.base import ExecutionResult

    ws = {
        "package.json": json.dumps(
            {"name": "p", "type": "module", "scripts": {"test": "node run_tests.js"}}
        ),
        "src/calc.js": "export function add(a, b) {\n  return a - b;\n}\n",
    }
    diff = (
        "--- a/src/calc.js\n"
        "+++ b/src/calc.js\n"
        "@@ -1,3 +1,3 @@\n"
        " export function add(a, b) {\n"
        "-  return a - b;\n"
        "+  return a + b;\n"
        " }\n"
    )
    sb = _ScriptedSandbox(
        [
            ExecutionResult(
                command=["npm", "test"],
                exit_code=1,
                stdout="",
                stderr="AssertionError",
                timed_out=False,
                duration_seconds=0.01,
            ),
            ExecutionResult(
                command=["npm", "test"],
                exit_code=0,
                stdout="ok",
                stderr="",
                timed_out=False,
                duration_seconds=0.01,
            ),
        ]
    )
    res = grade_external_patch(
        workspace_files=ws,
        patch_diff=diff,
        test_command="npm test",
        sandbox=sb,
        flaky_check=False,
    )
    assert res.verdict == "NEEDS_APPROVAL"
    assert res.unverified_report is True
    assert any("NO_STRUCTURED_REPORT" in r for r in res.reasons)
    assert res.proof_bundle is not None
    assert verify_proof_bundle(res.proof_bundle) is True


def test_grade_external_patch_preserves_pytest_k_expression_argv() -> None:
    ws = {
        "src/__init__.py": "",
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
        "tests/test_calc.py": (
            "from src.calc import add\n\n"
            "def test_add() -> None:\n    assert add(2, 3) == 5\n\n"
            "def test_slow_case() -> None:\n    assert add(1, 1) == 2\n"
        ),
    }
    diff = (
        "--- a/src/calc.py\n"
        "+++ b/src/calc.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def add(a: int, b: int) -> int:\n"
        "-    return a - b\n"
        "+    return a + b\n"
    )
    observed_cmds: list[list[str]] = []

    class _CheckingSandbox(SandboxProvider):
        def __init__(self) -> None:
            self._calls = 0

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
            cmd = list(command)
            observed_cmds.append(cmd)
            self._calls += 1
            # Reject split -k tokens explicitly to mirror pytest exit=4 behavior.
            if "-k" in cmd and cmd[cmd.index("-k") + 1] != "not slow_case":
                return ExecutionResult(
                    command=cmd,
                    exit_code=4,
                    stdout="",
                    stderr="ERROR: file or directory not found: slow_case",
                    timed_out=False,
                    duration_seconds=0.01,
                    test_report=TestReportSummary(
                        format="junit_xml", total=0, passed=0, failed=0, errors=0, skipped=0
                    ),
                )
            if self._calls == 1:
                return _exec_fail(cmd)
            return _exec_pass(cmd)

    res = grade_external_patch(
        workspace_files=ws,
        patch_diff=diff,
        test_command=["pytest", "-q", "tests/test_calc.py"],
        regression_command=["pytest", "-q", "-k", "not slow_case"],
        sandbox=_CheckingSandbox(),
        flaky_check=False,
    )
    assert res.verdict == "CHECKS_PASSED"
    assert res.status == "CHECKS_PASSED"
    assert res.regression_passed is True
    assert observed_cmds[-1] == ["pytest", "-q", "-k", "not slow_case"]


def test_grade_external_patch_allow_new_files_and_workflow_escalation() -> None:
    ws = {
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
        "tests/test_calc.py": "def test_add() -> None:\n    assert True\n",
        ".patchpilot.yml": "use_default_risk_rules: false\n",
    }
    new_doc_diff = (
        "--- /dev/null\n"
        "+++ b/docs/note.md\n"
        "@@ -0,0 +1,2 @@\n"
        "+# Note\n"
        "+Safe docs.\n"
    )
    sb_default = _ScriptedSandbox([_exec_pass(["pytest", "-q"]), _exec_pass(["pytest", "-q"])])
    res_default = grade_external_patch(
        workspace_files=ws,
        patch_diff=new_doc_diff,
        test_command="pytest -q",
        sandbox=sb_default,
        allow_passing_baseline=True,
    )
    assert res_default.verdict == "REJECTED"
    assert res_default.status == "POLICY_VIOLATION"
    assert "Refusing new file creation" in res_default.reasons[0]

    sb_new = _ScriptedSandbox([_exec_pass(["pytest", "-q"]), _exec_pass(["pytest", "-q"])])
    res_new = grade_external_patch(
        workspace_files=ws,
        patch_diff=new_doc_diff,
        test_command="pytest -q",
        sandbox=sb_new,
        allow_passing_baseline=True,
        allow_new_files=True,
    )
    assert res_new.verdict == "CHECKS_PASSED"
    assert res_new.files_touched == ["docs/note.md"]
    assert res_new.proof_bundle is not None

    for unsafe_path, body in (
        ("tests/test_hacked.py", "+def test_hack(): pass"),
        ("src/hacked.test.ts", "+test('x', () => {})"),
        ("package.json", '+{"name":"evil"}'),
        ("pyproject.toml", '+[project]\n+name="evil"'),
        (".patchpilot.yml", "+max_files_touched: 99"),
        ("../escape.py", "+x = 1"),
    ):
        unsafe_diff = f"--- /dev/null\n+++ b/{unsafe_path}\n@@ -0,0 +1,1 @@\n{body}\n"
        res_bad = grade_external_patch(
            workspace_files=ws,
            patch_diff=unsafe_diff,
            test_command="pytest -q",
            sandbox=_ScriptedSandbox([]),
            allow_passing_baseline=True,
            allow_new_files=True,
        )
        assert res_bad.verdict == "REJECTED"
        assert res_bad.status == "TAMPER_DETECTED"

    # .github/workflows/** escalates to NEEDS_APPROVAL even when use_default_risk_rules=False.
    wf_diff = (
        "--- /dev/null\n"
        "+++ b/.github/workflows/extra.yml\n"
        "@@ -0,0 +1,1 @@\n"
        "+name: Extra\n"
    )
    sb_wf = _ScriptedSandbox([_exec_pass(["pytest", "-q"]), _exec_pass(["pytest", "-q"])])
    res_wf = grade_external_patch(
        workspace_files=ws,
        patch_diff=wf_diff,
        test_command="pytest -q",
        sandbox=sb_wf,
        allow_passing_baseline=True,
        allow_new_files=True,
    )
    assert res_wf.verdict == "NEEDS_APPROVAL"
    assert res_wf.status == "NEEDS_APPROVAL"
    assert any(".github/workflows" in r for r in res_wf.reasons)
