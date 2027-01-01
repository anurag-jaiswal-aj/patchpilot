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
    ) -> None:
        self.cwd = "/vercel/sandbox"
        self.fs = _FakeFS(log)
        self._log = log
        self._pytest_present = pytest_present
        self._run_exc = run_exc
        self._stdout = stdout
        self._stderr = stderr
        self._returncode = returncode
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

    # Verify no host secrets are injected into sandbox command env.
    test_env = sandbox.commands[-1][2]
    assert test_env == {
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "PYTHONPATH": "/vercel/sandbox",
    }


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
