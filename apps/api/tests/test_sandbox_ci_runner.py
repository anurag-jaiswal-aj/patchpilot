from __future__ import annotations

import json
import sys
from pathlib import Path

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
        SandboxConfig(timeout_seconds=3),
        allow_host_exec=True,
    )
    script = (
        "import os, subprocess, sys, time; "
        "print(os.getcwd(), flush=True); "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "time.sleep(30)"
    )
    res = provider.run({"noop.py": "x = 1\n"}, [sys.executable, "-c", script], timeout_seconds=3)
    assert res.timed_out is True
    assert res.exit_code == 124
    lines = [line for line in res.stdout.strip().splitlines() if line]
    assert lines, f"Expected child cwd output before timeout; stderr={res.stderr!r}"
    workdir = lines[0]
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


def test_ci_runner_linux_isolated_nobody_mount_pid_netns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess
    from pathlib import Path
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
        base_env={
            "GITHUB_ACTIONS": "true",
            "PATH": "/usr/bin",
            "HOME": "/tmp",
            "GITHUB_TOKEN": "gh-secret",
            "GEMINI_API_KEY": "secret",
        },
        platform="linux",
        probe_runner=_fake_probe,
    )
    res = provider.run({"app.py": "x = 1\n"}, ["pytest", "-q"])
    assert res.network_disabled is True
    assert res.fs_isolated is True
    assert res.isolation_mode == "linux_isolated_nobody"
    assert len(probe_calls) == 2
    assert probe_calls[0][:8] == [
        "sudo",
        "-n",
        "unshare",
        "--net",
        "--pid",
        "--mount",
        "--fork",
        "--mount-proc",
    ]
    wrapped = popen_calls[0][0]
    assert wrapped[:9] == [
        "sudo",
        "-n",
        "unshare",
        "--net",
        "--pid",
        "--mount",
        "--fork",
        "--mount-proc",
        "--",
    ]
    assert "sh" in wrapped and "-c" in wrapped
    assert "setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs" in wrapped[11]
    assert not any("gh-secret" in tok or "secret" in tok for tok in wrapped)
    assert "GEMINI_API_KEY" not in popen_calls[0][1]
    assert "GITHUB_TOKEN" not in popen_calls[0][1]

    # Cached probe is not re-run on subsequent invocations for the same binary.
    res2 = provider.run({"app.py": "x = 1\n"}, ["pytest", "-q"])
    assert res2.isolation_mode == "linux_isolated_nobody"
    assert res2.fs_isolated is True
    assert len(probe_calls) == 2
    del Path


def test_ci_runner_refuses_binary_unreadable_or_unisolated_fallback_in_ci(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess
    from typing import Any

    def _fail_bin_probe(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        if "--version" in cmd:
            return subprocess.CompletedProcess(cmd, 1)
        return subprocess.CompletedProcess(cmd, 0)

    provider = CIRunnerSandboxProvider(
        base_env={
            "GITHUB_ACTIONS": "true",
            "PATH": "/usr/bin",
            "GITHUB_TOKEN": "gh-secret",
        },
        platform="linux",
        probe_runner=_fail_bin_probe,
    )
    with pytest.raises(PermissionError, match="linux_isolated_nobody"):
        provider.run({"app.py": "x = 1\n"}, [sys.executable, "-c", "print(1)"])

    # Unprivileged unshare without --no-new-privs is NEVER accepted as isolated either.
    def _only_user_unshare(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(cmd, 0 if cmd[0] == "unshare" else 1)

    provider2 = CIRunnerSandboxProvider(
        base_env={"GITHUB_ACTIONS": "true", "PATH": "/usr/bin"},
        platform="linux",
        probe_runner=_only_user_unshare,
    )
    with pytest.raises(PermissionError, match="linux_isolated_nobody"):
        provider2.run({"app.py": "x = 1\n"}, [sys.executable, "-c", "print(1)"])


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
    assert res.fs_isolated is False
    assert res.isolation_mode == "host_process"

    strict_provider = CIRunnerSandboxProvider(
        allow_host_exec=True,
        require_network_isolation=True,
        platform="linux",
        probe_runner=_fail_probe,
    )
    with pytest.raises(PermissionError, match="linux_isolated_nobody"):
        strict_provider.run({"ok.py": "x = 1\n"}, [sys.executable, "-c", "print('nope')"])

    ci_auto_fail = CIRunnerSandboxProvider(
        base_env={"GITHUB_ACTIONS": "true", "PATH": "/usr/bin"},
        platform="linux",
        probe_runner=_fail_probe,
    )
    with pytest.raises(PermissionError, match="linux_isolated_nobody"):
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
    dumped["reproduction"].pop("fs_isolated", None)
    assert verify_proof_bundle(ProofBundle.model_validate(dumped)) is True


def test_ci_runner_collect_ro_rebinds_includes_pyvenv_uv_runtime(tmp_path: Path) -> None:
    import os

    from sandbox.ci_runner_impl import _collect_ro_rebinds

    home_dir = Path(os.path.abspath(tmp_path / "runner"))
    uv_py_root = home_dir / ".local" / "share" / "uv" / "python" / "cpython-3.13"
    (uv_py_root / "bin").mkdir(parents=True)
    venv_dir = home_dir / "work" / "repo" / "apps" / "api" / ".venv"
    (venv_dir / "bin").mkdir(parents=True)
    (venv_dir / "pyvenv.cfg").write_text(f"home = {uv_py_root / 'bin'}\n", encoding="utf-8")
    py_bin = venv_dir / "bin" / "python"
    py_bin.write_text("", encoding="utf-8")

    env = {"HOME": str(home_dir), "GITHUB_WORKSPACE": str(home_dir / "work" / "repo")}
    rebinds = _collect_ro_rebinds(
        [str(home_dir)],
        {**env, "VIRTUAL_ENV": str(venv_dir)},
        str(py_bin),
    )
    assert str(venv_dir) in rebinds
    assert str(uv_py_root) in rebinds


def test_ci_runner_masks_runner_temp_and_rejects_newline_rebind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os
    import tempfile

    import sandbox.ci_runner_impl as ci_mod

    monkeypatch.setattr(ci_mod, "_detect_git_root", lambda _start: None)
    with tempfile.TemporaryDirectory(prefix="pp-ci-mask-", dir=Path.home()) as td:
        base = Path(os.path.abspath(td))
        home_dir = base / "runner_home"
        runner_temp = base / "runner_temp_external"
        nl_venv = runner_temp / "bad\nvenv"
        home_dir.mkdir(parents=True)
        nl_venv.mkdir(parents=True)

        masks = ci_mod._collect_mask_paths(
            {"HOME": str(home_dir), "RUNNER_TEMP": str(runner_temp)}
        )
        assert any(
            home_dir.resolve() == Path(m) or home_dir.resolve().is_relative_to(Path(m))
            for m in masks
        )
        assert any(
            runner_temp.resolve() == Path(m) or runner_temp.resolve().is_relative_to(Path(m))
            for m in masks
        )

        rebinds = ci_mod._collect_ro_rebinds(
            [str(runner_temp)],
            {"VIRTUAL_ENV": str(nl_venv)},
            "/usr/bin/python3",
        )
        assert all("\n" not in item for item in rebinds)
        assert str(nl_venv) not in rebinds


def test_ci_runner_monorepo_node_modules_mounts_keep_mask_and_nnp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess
    from typing import Any

    repo = tmp_path / "mono"
    api = repo / "api"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text("SECRET_TOKEN\n", encoding="utf-8")
    (repo / "node_modules" / ".pnpm").mkdir(parents=True)
    (api / "node_modules" / ".bin").mkdir(parents=True)
    (api / "src").mkdir(parents=True)
    (api / "src" / "app.ts").write_text("export const x = 1\n", encoding="utf-8")

    popen_calls: list[tuple[list[str], dict[str, str]]] = []

    def _ok_probe(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(cmd, 0)

    class _FakeProc:
        pid = 8888
        returncode = 0

        def communicate(self, timeout: int | None = None) -> tuple[bytes, bytes]:
            del timeout
            return b"1 passed\n", b""

    def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakeProc:
        popen_calls.append((cmd, dict(kwargs["env"])))
        return _FakeProc()

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    provider = CIRunnerSandboxProvider(
        base_env={
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKSPACE": str(repo),
            "PATH": "/usr/bin",
            "HOME": "/tmp",
            "GITHUB_TOKEN": "gh-secret",
        },
        working_dir=api,
        repo_root=repo,
        platform="linux",
        probe_runner=_ok_probe,
    )
    res = provider.run(
        {"src/app.ts": "export const x = 1\n"},
        ["npx", "--no-install", "vitest", "run"],
    )
    assert res.isolation_mode == "linux_isolated_nobody"
    assert res.fs_isolated is True
    assert res.network_disabled is True
    wrapped, env_map = popen_calls[0]
    assert wrapped[:9] == [
        "sudo",
        "-n",
        "unshare",
        "--net",
        "--pid",
        "--mount",
        "--fork",
        "--mount-proc",
        "--",
    ]
    assert "mount -o remount,ro,bind" in wrapped[11]
    assert "setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs" in wrapped[11]
    assert "/mnt/ws/api" in wrapped
    assert str((api / "node_modules").resolve()) in wrapped
    assert "/mnt/ws/api/node_modules" in wrapped
    assert str((repo / "node_modules").resolve()) in wrapped
    assert "/mnt/ws/node_modules" in wrapped
    assert not any(".git" in tok or "src/app.ts" in tok for tok in wrapped)
    assert env_map["PYTHONPATH"] == "/mnt/ws/api"
    assert "GITHUB_WORKSPACE" not in env_map
    assert "GITHUB_TOKEN" not in env_map


def test_ci_runner_stage_seed_repo_files_restores_binaries_and_siblings_safely(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os
    import subprocess
    from typing import Any

    from sandbox.ci_runner_impl import _stage_seed_repo_files

    seed = tmp_path / "seed"
    (seed / "backend" / "data").mkdir(parents=True)
    (seed / "web" / "src" / "api").mkdir(parents=True)
    (seed / ".git").mkdir()
    (seed / "node_modules" / "pkg").mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("do-not-follow", encoding="utf-8")

    (seed / "backend" / "app.py").write_text("stale\n", encoding="utf-8")
    (seed / "backend" / "data" / "analytics.db").write_bytes(b"\x00SQLite\x01\x02")
    (seed / "web" / "src" / "api" / "client.ts").write_text(
        "export const ok = true;\n", encoding="utf-8"
    )
    (seed / ".git" / "config").write_text("secret=1\n", encoding="utf-8")
    (seed / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
    (seed / ".env.local").write_text("API_KEY=secret2\n", encoding="utf-8")
    (seed / "node_modules" / "pkg" / "index.js").write_text(
        "module.exports = 1;\n", encoding="utf-8"
    )
    (seed / "backend" / "escape.txt").symlink_to(outside)

    stage = tmp_path / "stage"
    _stage_seed_repo_files(
        seed_repo_dir=seed,
        root_path=stage,
        rel_workdir="backend",
        files={"app.py": "patched\n"},
        fs_isolated=True,
    )

    assert (stage / "backend" / "data" / "analytics.db").read_bytes() == b"\x00SQLite\x01\x02"
    assert (stage / "web" / "src" / "api" / "client.ts").read_text(encoding="utf-8") == (
        "export const ok = true;\n"
    )
    assert not (stage / "backend" / "app.py").exists()
    assert not (stage / ".git").exists()
    assert not (stage / ".env").exists()
    assert not (stage / ".env.local").exists()
    assert not (stage / "node_modules").exists()
    assert not (stage / "backend" / "escape.txt").exists()

    assert (os.stat(stage / "backend").st_mode & 0o777) == 0o777
    assert (os.stat(stage / "backend" / "data").st_mode & 0o777) == 0o777
    assert (os.stat(stage / "backend" / "data" / "analytics.db").st_mode & 0o777) == 0o666
    assert (os.stat(stage / "web").st_mode & 0o777) == 0o755
    assert (os.stat(stage / "web" / "src" / "api" / "client.ts").st_mode & 0o777) == 0o644

    # Also verify CIRunnerSandboxProvider.run passes seed_repo_dir without clobbering patched files.
    repo = tmp_path / "repo"
    (repo / "backend").mkdir(parents=True)
    observed: dict[str, Any] = {}

    class _FakeProc:
        returncode = 0

        def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
            del timeout
            return b"1 passed\n", b""

    def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakeProc:
        del cmd
        cwd_path = Path(kwargs["cwd"])
        observed["app"] = (cwd_path / "app.py").read_text(encoding="utf-8")
        observed["db"] = (cwd_path / "data" / "analytics.db").read_bytes()
        observed["sibling"] = (cwd_path.parent / "web" / "src" / "api" / "client.ts").exists()
        return _FakeProc()

    def _ok_probe(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        del kwargs
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)
    provider = CIRunnerSandboxProvider(
        base_env={"GITHUB_ACTIONS": "true", "PATH": "/usr/bin", "HOME": "/tmp"},
        working_dir=repo / "backend",
        repo_root=repo,
        platform="linux",
        probe_runner=_ok_probe,
    )
    provider.set_seed_repo_dir(seed)
    res = provider.run({"app.py": "patched\n"}, ["pytest", "-q"])
    assert res.exit_code == 0
    assert observed["app"] == "patched\n"
    assert observed["db"] == b"\x00SQLite\x01\x02"
    assert observed["sibling"] is True


def test_ci_runner_mount_script_uses_overlay_with_ro_fallback_and_writable_workdir() -> None:
    from sandbox.ci_runner_impl import _MOUNT_ISOLATION_SCRIPT

    assert "link set lo up" in _MOUNT_ISOLATION_SCRIPT
    assert "size=64m tmpfs /mnt" in _MOUNT_ISOLATION_SCRIPT
    assert 'chmod 0777 "$CHILD_WORK" /mnt/report' in _MOUNT_ISOLATION_SCRIPT
    assert "mount -t overlay overlay" in _MOUNT_ISOLATION_SCRIPT
    assert ".vite-temp" in _MOUNT_ISOLATION_SCRIPT
    assert ".vitest-cache" in _MOUNT_ISOLATION_SCRIPT
    assert 'mount -o remount,ro,bind "$nm_dst"' in _MOUNT_ISOLATION_SCRIPT


