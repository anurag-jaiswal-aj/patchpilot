from __future__ import annotations

import json
import sys

import pytest

from config import Settings
from main import create_app
from sandbox.base import SandboxConfig, SandboxPathError
from sandbox.ci_runner_impl import (
    TARGET_PATH_ENV,
    TARGET_PYTHON_ENV,
    TARGET_VIRTUAL_ENV,
    CIRunnerSandboxProvider,
    build_scrubbed_env,
)


def test_ci_runner_refuses_outside_github_actions_without_opt_in() -> None:
    provider = CIRunnerSandboxProvider(base_env={"PATH": "/usr/bin"})
    assert provider.is_available() is False
    with pytest.raises(PermissionError, match="GITHUB_ACTIONS=true"):
        provider.run({"ok.py": "x = 1\n"}, [sys.executable, "-c", "print('hi')"])


def test_ci_runner_strips_secrets_and_prefers_target_venv() -> None:
    raw_env = {
        "GITHUB_ACTIONS": "true",
        "PATCHPILOT_ALLOW_UNISOLATED_HOST": "true",
        "PATH": "/patchpilot/venv/bin:/usr/bin",
        "VIRTUAL_ENV": "/patchpilot/venv",
        "PYTHONPATH": "/host/leak",
        "HOME": "/home/runner",
        "LANG": "C.UTF-8",
        "GEMINI_API_KEY": "secret-gemini",
        "GROQ_API_KEY": "secret-groq",
        "GITHUB_TOKEN": "secret-gh",
        "E2B_API_KEY": "secret-e2b",
        "AWS_SECRET_ACCESS_KEY": "secret-aws",
        TARGET_PATH_ENV: "/consumer/venv/bin:/usr/bin",
        TARGET_VIRTUAL_ENV: "/consumer/venv",
        TARGET_PYTHON_ENV: sys.executable,
    }
    scrubbed = build_scrubbed_env(workdir="/tmp/isolated", base_env=raw_env)
    assert scrubbed["PATH"] == "/consumer/venv/bin:/usr/bin"
    assert scrubbed["VIRTUAL_ENV"] == "/consumer/venv"
    assert scrubbed["PYTHONPATH"] == "/tmp/isolated"
    assert scrubbed["PYTHONDONTWRITEBYTECODE"] == "1"
    assert scrubbed["PYTHONUNBUFFERED"] == "1"
    for secret in (
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "GITHUB_TOKEN",
        "E2B_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
    ):
        assert secret not in scrubbed

    provider = CIRunnerSandboxProvider(base_env=raw_env)
    script = (
        "import json, os; from pathlib import Path; "
        "Path('marker.txt').write_text('x'); "
        "print(json.dumps({'keys': sorted(os.environ.keys()), "
        "'cwd': os.getcwd(), 'pp': os.environ.get('PYTHONPATH'), "
        "'venv': os.environ.get('VIRTUAL_ENV')}))"
    )
    res = provider.run({"hello.py": "VALUE = 42\n"}, [sys.executable, "-c", script])
    assert res.exit_code == 0
    assert res.timed_out is False
    data = json.loads(res.stdout)
    for secret in (
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "GITHUB_TOKEN",
        "E2B_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
    ):
        assert secret not in data["keys"]
    assert data["pp"] == data["cwd"]
    assert data["venv"] == "/consumer/venv"
    # Verify TemporaryDirectory was cleaned up immediately.
    from pathlib import Path

    assert not Path(data["cwd"]).exists()


def test_ci_runner_rejects_path_traversal() -> None:
    provider = CIRunnerSandboxProvider(allow_host_exec=True)
    for bad in ("../escape.py", "/etc/passwd", "a/../../b.py"):
        with pytest.raises(SandboxPathError):
            provider.run({bad: "x = 1\n"}, [sys.executable, "-c", "print(1)"])


def test_ci_runner_timeout_kills_process_group_and_cleans_up() -> None:
    provider = CIRunnerSandboxProvider(
        SandboxConfig(timeout_seconds=1),
        allow_host_exec=True,
    )
    script = (
        "import os, subprocess, sys, time; "
        "print(os.getcwd(), flush=True); "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "time.sleep(30)"
    )
    res = provider.run({"noop.py": "x = 1\n"}, [sys.executable, "-c", script], timeout_seconds=1)
    assert res.timed_out is True
    assert res.exit_code == 124
    workdir = res.stdout.strip().splitlines()[0]
    from pathlib import Path

    assert not Path(workdir).exists()


def test_fastapi_rejects_ci_runner_sandbox_provider() -> None:
    with pytest.raises(RuntimeError, match="ci_runner"):
        create_app(Settings(_env_file=None, sandbox_provider="ci_runner"))  # type: ignore[call-arg]


def test_ci_runner_validates_node_commands_and_rejects_injection() -> None:
    from sandbox.ci_runner_impl import _normalize_ci_command

    assert _normalize_ci_command(["npx", "--no-install", "vitest", "run"], python_bin=None) == [
        "npx",
        "--no-install",
        "vitest",
        "run",
    ]
    assert _normalize_ci_command(["npx", "jest", "--ci"], python_bin=None) == [
        "npx",
        "jest",
        "--ci",
    ]
    assert _normalize_ci_command(["npm", "test"], python_bin=None) == ["npm", "test"]
    assert _normalize_ci_command(["./node_modules/.bin/vitest", "run"], python_bin=None) == [
        "./node_modules/.bin/vitest",
        "run",
    ]
    for bad in (
        ["node", "-e", "process.exit(0)"],
        ["npx", "malicious-pkg"],
        ["npm", "exec", "evil"],
        ["npx", "vitest", "run; rm -rf /"],
        ["npx", "vitest", "$(whoami)"],
    ):
        with pytest.raises(ValueError):
            _normalize_ci_command(bad, python_bin=None)


def test_ci_runner_probe_a_unprivileged_netns(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess
    from typing import Any

    probe_calls: list[list[str]] = []
    popen_calls: list[tuple[list[str], dict[str, str]]] = []

    def _fake_probe(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        probe_calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0)

    class _FakeProc:
        pid = 9999
        returncode = 0

        def communicate(self, timeout: int | None = None) -> tuple[bytes, bytes]:
            del timeout
            return b"1 passed\n", b""

    def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakeProc:
        popen_calls.append((cmd, dict(kwargs["env"])))
        return _FakeProc()

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    provider = CIRunnerSandboxProvider(
        base_env={"GITHUB_ACTIONS": "true", "PATH": "/usr/bin", "GEMINI_API_KEY": "secret"},
        platform="linux",
        probe_runner=_fake_probe,
    )
    res = provider.run({"app.py": "x = 1\n"}, ["pytest", "-q"])
    assert res.network_disabled is True
    assert res.isolation_mode == "linux_pid_netns"
    assert len(probe_calls) == 1
    assert probe_calls[0][:7] == [
        "unshare",
        "--user",
        "--map-root-user",
        "--net",
        "--pid",
        "--fork",
        "--mount-proc",
    ]
    assert popen_calls[0][0][:8] == [
        "unshare",
        "--user",
        "--map-root-user",
        "--net",
        "--pid",
        "--fork",
        "--mount-proc",
        "--",
    ]
    assert "GEMINI_API_KEY" not in popen_calls[0][1]

    # Cached probe is not re-run on subsequent invocations for the same binary.
    res2 = provider.run({"app.py": "x = 1\n"}, ["pytest", "-q"])
    assert res2.isolation_mode == "linux_pid_netns"
    assert len(probe_calls) == 1


def test_ci_runner_probe_b_sudo_nobody_and_probe_c_sudo_user_pid_netns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os
    import subprocess
    from typing import Any

    probe_calls: list[list[str]] = []
    popen_calls: list[tuple[list[str], dict[str, str]]] = []

    def _fake_probe_nobody(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        probe_calls.append(cmd)
        # Fail Probe A (AppArmor restricting userns), succeed Probe B (nobody + binary check).
        rc = 1 if cmd[0] == "unshare" else 0
        return subprocess.CompletedProcess(cmd, rc)

    class _FakeProc:
        pid = 9998
        returncode = 0

        def communicate(self, timeout: int | None = None) -> tuple[bytes, bytes]:
            del timeout
            return b"ok\n", b""

    def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakeProc:
        popen_calls.append((cmd, dict(kwargs["env"])))
        return _FakeProc()

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    provider = CIRunnerSandboxProvider(
        base_env={
            "GITHUB_ACTIONS": "true",
            "PATH": "/usr/bin",
            "HOME": "/home/runner",
            "GITHUB_TOKEN": "gh-secret",
            "GEMINI_API_KEY": "gem-secret",
        },
        platform="linux",
        probe_runner=_fake_probe_nobody,
    )
    res = provider.run({"app.py": "x = 1\n"}, [sys.executable, "-c", "print(1)"])
    assert res.network_disabled is True
    assert res.isolation_mode == "linux_pid_netns"
    wrapped = popen_calls[0][0]
    assert wrapped[:9] == [
        "sudo",
        "-n",
        "unshare",
        "--net",
        "--pid",
        "--fork",
        "--mount-proc",
        "--",
        "setpriv",
    ]
    assert "--reuid=65534" in wrapped
    assert "--regid=65534" in wrapped
    assert "--clear-groups" in wrapped
    assert "--no-new-privs" in wrapped
    assert "env" in wrapped and "-i" in wrapped
    assert not any("gh-secret" in tok or "gem-secret" in tok for tok in wrapped)
    assert "GITHUB_TOKEN" not in popen_calls[0][1]
    assert "GEMINI_API_KEY" not in popen_calls[0][1]

    # When binary is not readable by nobody, fall through to Probe C (same UID, isolated PID+NET).
    popen_calls.clear()

    def _fake_probe_user_fallback(
        cmd: list[str], **_kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        if cmd[0] == "unshare":
            return subprocess.CompletedProcess(cmd, 1)
        if "--reuid=65534" in cmd and cmd[-1] == "--version":
            return subprocess.CompletedProcess(cmd, 1)
        return subprocess.CompletedProcess(cmd, 0)

    provider_c = CIRunnerSandboxProvider(
        base_env={
            "GITHUB_ACTIONS": "true",
            "PATH": "/usr/bin",
            "GITHUB_TOKEN": "gh-secret",
        },
        platform="linux",
        probe_runner=_fake_probe_user_fallback,
    )
    res_c = provider_c.run({"app.py": "x = 1\n"}, [sys.executable, "-c", "print(1)"])
    assert res_c.network_disabled is True
    assert res_c.isolation_mode == "linux_pid_netns"
    wrapped_c = popen_calls[0][0]
    assert f"--reuid={os.getuid()}" in wrapped_c
    assert f"--regid={os.getgid()}" in wrapped_c
    assert "--no-new-privs" in wrapped_c
    assert "--pid" in wrapped_c and "--fork" in wrapped_c and "--mount-proc" in wrapped_c


def test_ci_runner_fallback_and_fail_closed_and_proof_hash_compat() -> None:
    import subprocess
    from typing import Any

    from agent.policy import LoadedPolicy, RepoPolicy
    from agent.schemas import (
        AuditVerdict,
        ProofBundle,
        ReproductionResult,
        RiskAssessment,
        RiskLevel,
        VerificationResult,
    )
    from integrations.proof_bundle import build_proof_bundle, verify_proof_bundle

    def _fail_probe(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(cmd, 1)

    open_provider = CIRunnerSandboxProvider(
        allow_host_exec=True,
        require_network_isolation=False,
        base_env={"PATH": "/usr/bin", "PATCHPILOT_ALLOW_UNISOLATED_HOST": "true"},
        platform="linux",
        probe_runner=_fail_probe,
    )
    res = open_provider.run({"ok.py": "x = 1\n"}, [sys.executable, "-c", "print('open')"])
    assert res.exit_code == 0
    assert res.network_disabled is False
    assert res.isolation_mode == "host_process"

    strict_provider = CIRunnerSandboxProvider(
        allow_host_exec=True,
        require_network_isolation=True,
        platform="linux",
        probe_runner=_fail_probe,
    )
    with pytest.raises(PermissionError, match="linux_pid_netns"):
        strict_provider.run({"ok.py": "x = 1\n"}, [sys.executable, "-c", "print('nope')"])

    ci_auto_fail = CIRunnerSandboxProvider(
        base_env={"GITHUB_ACTIONS": "true", "PATH": "/usr/bin"},
        platform="linux",
        probe_runner=_fail_probe,
    )
    with pytest.raises(PermissionError, match="linux_pid_netns"):
        ci_auto_fail.run({"ok.py": "x = 1\n"}, [sys.executable, "-c", "print('nope')"])

    # Backward compatibility: isolation_mode=None is stripped from canonical hash.
    repro = ReproductionResult(
        reproduced=True,
        exit_code=1,
        matched_exception=True,
        matched_test_id=True,
        stdout="FAIL",
        stderr="",
        timed_out=False,
        reason="ok",
    )
    bundle = build_proof_bundle(
        repro_command=["pytest", "-q"],
        verify_command=["pytest", "-q"],
        reproduction=repro,
        verification=VerificationResult(
            passed=True, exit_code=0, stdout="1 passed", stderr="", timed_out=False
        ),
        unified_diff="",
        loaded_policy=LoadedPolicy(policy=RepoPolicy(), source="defaults", policy_sha256="a" * 64),
        risk_assessment=RiskAssessment(level=RiskLevel.LOW),
        audit_verdict=AuditVerdict(
            approved=True, severity="LOW", auditor_provider="mock", auditor_model="m"
        ),
        steps_used=7,
        max_steps=11,
        patch_attempts=1,
        elapsed_seconds=1.2,
        usage=[],
    )
    dumped = bundle.model_dump(mode="json")
    dumped["reproduction"].pop("isolation_mode", None)
    assert verify_proof_bundle(ProofBundle.model_validate(dumped)) is True
