from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from config import Settings
from sandbox.base import SandboxConfig, SandboxPathError
from sandbox.factory import build_sandbox_provider
from sandbox.vercel_impl import VercelSandboxProvider


class _FakeFS:
    def __init__(self, log: list[str]) -> None:
        self._log = log
        self.files: dict[str, str] = {}
        self.dirs: list[str] = []

    def mkdir(self, path: str, *, recursive: bool = True) -> None:
        del recursive
        self.dirs.append(path)
        self._log.append(f"mkdir:{path}")

    def write_text(self, path: str, content: str) -> None:
        self.files[path] = content
        self._log.append(f"write:{path}")


class _FakeSandbox:
    def __init__(
        self,
        log: list[str],
        *,
        pytest_present: bool = False,
        run_exc: Exception | None = None,
        stdout: bytes = b"1 passed in 0.01s\n",
        stderr: bytes = b"",
        returncode: int = 0,
        batch_install_rc: int = 0,
        batch_install_stderr: bytes = b"",
    ) -> None:
        self.cwd = "/vercel/sandbox"
        self.fs = _FakeFS(log)
        self._log = log
        self._pytest_present = pytest_present
        self._run_exc = run_exc
        self._stdout = stdout
        self._stderr = stderr
        self._returncode = returncode
        self._batch_install_rc = batch_install_rc
        self._batch_install_stderr = batch_install_stderr
        self.commands: list[tuple[str, list[str], dict[str, str] | None]] = []
        self.destroyed = False

    def __enter__(self) -> _FakeSandbox:
        self._log.append("enter")
        return self

    def __exit__(self, *_args: object) -> None:
        self.destroyed = True
        self._log.append("destroy")

    def update_network_policy(self, policy: Any) -> None:
        self._log.append(f"network_policy:{policy}")

    def run_command(
        self,
        command: str,
        args: list[str],
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        kill_after: float | None = None,
        capture_output: bool = False,
    ) -> Any:
        del cwd, kill_after, capture_output
        self.commands.append((command, list(args), dict(env) if env else None))
        if args == ["-m", "pytest", "--version"]:
            self._log.append("probe_pytest")
            return SimpleNamespace(
                returncode=0 if self._pytest_present else 1, stdout=b"", stderr=b""
            )
        if args[:3] == ["-m", "pip", "install"]:
            if len(args) > 9:
                self._log.append("install_batch")
                return SimpleNamespace(
                    returncode=self._batch_install_rc,
                    stdout=b"",
                    stderr=self._batch_install_stderr,
                )
            self._log.append("install_pytest")
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        self._log.append("run_tests")
        if self._run_exc is not None:
            raise self._run_exc
        return SimpleNamespace(
            returncode=self._returncode,
            stdout=self._stdout,
            stderr=self._stderr,
        )


class _FakeClient:
    def __init__(self, sandbox: _FakeSandbox, log: list[str]) -> None:
        self._sandbox = sandbox
        self._log = log
        self.closed = False
        self.create_kwargs: dict[str, Any] = {}

    def create_sandbox(self, **kwargs: Any) -> _FakeSandbox:
        self.create_kwargs = kwargs
        self._log.append("create")
        return self._sandbox

    def close(self) -> None:
        self.closed = True
        self._log.append("close")


def test_vercel_auth_availability(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VERCEL_OIDC_TOKEN", raising=False)
    assert VercelSandboxProvider().is_available() is False
    assert VercelSandboxProvider(token="t", team_id="tm").is_available() is False
    assert (
        VercelSandboxProvider(token="t", team_id="tm", project_id="p").is_available() is True
    )
    assert VercelSandboxProvider(oidc_token="oidc").is_available() is True


def test_vercel_denies_network_before_uploading_untrusted_code() -> None:
    log: list[str] = []
    sandbox = _FakeSandbox(log, pytest_present=False)
    client = _FakeClient(sandbox, log)

    provider = VercelSandboxProvider(
        SandboxConfig(timeout_seconds=30),
        token="tok",
        team_id="team",
        project_id="proj",
        client_factory=lambda **_kw: client,
        deny_all_factory=lambda: "DENY_ALL",
    )
    res = provider.run(
        {"src/app.py": "x = 1\n", "tests/test_app.py": "def test_x(): assert True\n"},
        ["pytest", "-q"],
    )

    assert res.exit_code == 0
    assert res.timed_out is False
    assert client.create_kwargs["persistent"] is False
    assert client.create_kwargs["destroy"] is True
    assert sandbox.destroyed is True
    assert client.closed is True

    # Verify strict order: probe -> install pytest -> deny_all -> upload -> run_tests -> destroy.
    assert log.index("probe_pytest") < log.index("install_pytest")
    assert log.index("install_pytest") < log.index("network_policy:DENY_ALL")
    assert log.index("network_policy:DENY_ALL") < log.index("write:/vercel/sandbox/src/app.py")
    assert log.index("write:/vercel/sandbox/src/app.py") < log.index("run_tests")
    assert log.index("run_tests") < log.index("destroy")

    # Verify no host secrets are injected and src/ layout adds :/vercel/sandbox/src.
    test_env = sandbox.commands[-1][2]
    assert test_env == {
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "PYTHONPATH": "/vercel/sandbox:/vercel/sandbox/src",
    }
    assert res.deps_binary_only is True
    assert res.deps_installed == ()
    assert res.deps_skipped == ()
    assert res.deps_warning is None


def test_vercel_two_phase_wheel_install_order_and_src_pythonpath() -> None:
    log: list[str] = []
    sandbox = _FakeSandbox(log, pytest_present=False)
    client = _FakeClient(sandbox, log)

    provider = VercelSandboxProvider(
        SandboxConfig(timeout_seconds=30),
        token="tok",
        team_id="team",
        project_id="proj",
        client_factory=lambda **_kw: client,
        deny_all_factory=lambda: "DENY_ALL",
    )
    res = provider.run(
        {
            "pyproject.toml": (
                '[project]\nname = "demo"\ndependencies = ["pydantic>=2.0", "git+https://x/y"]\n'
            ),
            "src/demo/models.py": "x = 1\n",
            "tests/test_models.py": "def test_x(): assert True\n",
        },
        ["pytest", "-q"],
    )

    assert res.exit_code == 0
    assert res.deps_installed == ("pydantic>=2.0",)
    assert res.deps_binary_only is True
    assert res.deps_warning is None
    assert len(res.deps_skipped) == 1
    assert "git+" in res.deps_skipped[0]

    # Phase 1 batch wheel install must happen BEFORE deny_all, and deny_all BEFORE upload.
    assert log.index("install_batch") < log.index("network_policy:DENY_ALL")
    assert log.index("network_policy:DENY_ALL") < log.index("write:/vercel/sandbox/pyproject.toml")
    assert log.index("write:/vercel/sandbox/src/demo/models.py") < log.index("run_tests")

    install_cmd = sandbox.commands[0]
    assert install_cmd[0] == "python3"
    assert "--only-binary=:all:" in install_cmd[1]
    assert "--no-input" in install_cmd[1]
    assert install_cmd[1][-2:] == ["pytest", "pydantic>=2.0"]
    assert sandbox.commands[-1][2] is not None
    assert sandbox.commands[-1][2]["PYTHONPATH"] == "/vercel/sandbox:/vercel/sandbox/src"
    assert sandbox.destroyed is True
    assert client.closed is True


def test_vercel_batch_wheel_failure_falls_back_to_pytest_only_binary() -> None:
    log: list[str] = []
    sandbox = _FakeSandbox(
        log,
        pytest_present=False,
        batch_install_rc=1,
        batch_install_stderr=b"ERROR: No matching distribution found for exotic-sdist-only",
    )
    client = _FakeClient(sandbox, log)

    provider = VercelSandboxProvider(
        SandboxConfig(timeout_seconds=30),
        token="tok",
        team_id="team",
        project_id="proj",
        client_factory=lambda **_kw: client,
        deny_all_factory=lambda: "DENY_ALL",
    )
    res = provider.run(
        {
            "requirements.txt": "exotic-sdist-only>=1.0\n",
            "app.py": "x = 1\n",
        },
        ["pytest", "-q"],
    )

    assert res.exit_code == 0
    assert res.deps_installed == ()
    assert res.deps_binary_only is True
    assert res.deps_warning is not None
    assert "fell back to pytest-only" in res.deps_warning
    assert "exotic-sdist-only" in res.deps_warning

    assert log.index("install_batch") < log.index("install_pytest")
    assert log.index("install_pytest") < log.index("network_policy:DENY_ALL")
    assert "--only-binary=:all:" in sandbox.commands[0][1]
    assert "--only-binary=:all:" in sandbox.commands[1][1]
    assert sandbox.commands[1][1][-1] == "pytest"
    assert sandbox.commands[-1][2] is not None
    assert sandbox.commands[-1][2]["PYTHONPATH"] == "/vercel/sandbox"
    assert sandbox.destroyed is True


def test_vercel_rejects_path_traversal_before_creating_microvm() -> None:
    called = False

    def fail_factory(**_kw: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("Should not create sandbox on unsafe path")

    provider = VercelSandboxProvider(
        token="tok",
        team_id="team",
        project_id="proj",
        client_factory=fail_factory,
    )
    with pytest.raises(SandboxPathError):
        provider.run({"../escape.py": "x = 1\n"}, ["pytest", "-q"])
    assert called is False


def test_vercel_handles_timeout_truncation_and_cleanup() -> None:
    class SandboxTimeoutError(TimeoutError):
        pass

    log: list[str] = []
    sb_timeout = _FakeSandbox(log, pytest_present=True, run_exc=SandboxTimeoutError("boom"))
    client_timeout = _FakeClient(sb_timeout, log)
    provider = VercelSandboxProvider(
        SandboxConfig(timeout_seconds=10, max_output_bytes=1024),
        token="tok",
        team_id="team",
        project_id="proj",
        client_factory=lambda **_kw: client_timeout,
        deny_all_factory=lambda: "DENY_ALL",
    )
    res_to = provider.run({"a.py": "x = 1\n"}, ["pytest", "-q"])
    assert res_to.timed_out is True
    assert res_to.exit_code == 124
    assert sb_timeout.destroyed is True
    assert client_timeout.closed is True

    sb_big = _FakeSandbox(log, pytest_present=True, stdout=b"A" * 5000, stderr=b"B" * 5000)
    client_big = _FakeClient(sb_big, log)
    provider_big = VercelSandboxProvider(
        SandboxConfig(timeout_seconds=10, max_output_bytes=1024),
        token="tok",
        team_id="team",
        project_id="proj",
        client_factory=lambda **_kw: client_big,
        deny_all_factory=lambda: "DENY_ALL",
    )
    res_big = provider_big.run({"a.py": "x = 1\n"}, ["pytest", "-q"])
    assert "truncated to 1024 bytes" in res_big.stdout
    assert "truncated to 1024 bytes" in res_big.stderr
    assert sb_big.destroyed is True
    assert client_big.closed is True


def test_sandbox_factory_selects_vercel_provider() -> None:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        sandbox_provider="vercel",
        vercel_token="tok",
        vercel_team_id="team",
        vercel_project_id="proj",
    )
    provider = build_sandbox_provider(settings)
    assert isinstance(provider, VercelSandboxProvider)
    assert provider.is_available() is True


def test_vercel_node_two_phase_ignore_scripts_and_blocks_node_modules_upload() -> None:
    import json

    log: list[str] = []
    sandbox = _FakeSandbox(log, pytest_present=True)
    client = _FakeClient(sandbox, log)

    provider = VercelSandboxProvider(
        SandboxConfig(timeout_seconds=30),
        token="tok",
        team_id="team",
        project_id="proj",
        client_factory=lambda **_kw: client,
        deny_all_factory=lambda: "DENY_ALL",
    )
    res = provider.run(
        {
            "package.json": json.dumps(
                {
                    "name": "demo-ts",
                    "scripts": {"postinstall": "echo PWNED"},
                    "devDependencies": {
                        "vitest": "^3.0.0",
                        "evil": "file:../escape",
                    },
                }
            ),
            "src/app.ts": "export const x = 1;\n",
            "tests/app.test.ts": "import { expect, it } from 'vitest';\n",
            "node_modules/vitest/index.js": "throw new Error('hijacked')\n",
        },
        ["npx", "--no-install", "vitest", "run"],
    )

    assert res.exit_code == 0
    assert res.language == "node"
    assert res.deps_installed == ("vitest@^3.0.0",)
    assert res.deps_binary_only is False
    assert len(res.deps_skipped) == 1
    assert client.create_kwargs["image"] == "vercel/sandbox/node:22"

    # Phase 1 wrote synthetic script-free package.json BEFORE deny_all.
    synthetic_write = log.index("write:/vercel/sandbox/package.json")
    deny_idx = log.index("network_policy:DENY_ALL")
    assert synthetic_write < deny_idx
    assert log.index("run_tests") < deny_idx or sandbox.commands[0][0] == "npm"
    assert sandbox.commands[0][0] == "npm"
    assert "--ignore-scripts" in sandbox.commands[0][1]
    # Untrusted node_modules/ must NOT be uploaded after deny_all.
    assert "write:/vercel/sandbox/node_modules/vitest/index.js" not in log
    assert deny_idx < log.index("write:/vercel/sandbox/src/app.ts")
    # Test command env sets CI=true / NODE_ENV=test / NO_COLOR=1.
    assert sandbox.commands[-1][0] == "npx"
    assert sandbox.commands[-1][2] == {
        "CI": "true",
        "NODE_ENV": "test",
        "NO_COLOR": "1",
    }
    assert sandbox.destroyed is True
    assert client.closed is True
