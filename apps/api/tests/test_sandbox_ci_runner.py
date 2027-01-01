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
