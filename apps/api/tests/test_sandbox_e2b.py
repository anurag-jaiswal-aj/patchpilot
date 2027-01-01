from __future__ import annotations

from typing import Any

import pytest

from config import Settings
from sandbox.base import SandboxConfig, SandboxPathError
from sandbox.docker_impl import DockerSandboxProvider
from sandbox.e2b_impl import E2BSandboxProvider, normalize_e2b_command
from sandbox.factory import build_sandbox_provider


class FakeCommandExit(Exception):
    def __init__(self, exit_code: int, stdout: str = "", stderr: str = "") -> None:
        super().__init__(f"Command exited {exit_code}")
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr


class FakeE2BResult:
    def __init__(self, exit_code: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr


class FakeE2BSandbox:
    def __init__(self, run_outcome: Any) -> None:
        self._run_outcome = run_outcome
        self.written_files: dict[str, str] = {}
        self.ran_command: tuple[str, dict[str, Any]] | None = None
        self.killed = False
        self.files = self
        self.commands = self

    def write(self, path: str, content: str) -> None:
        self.written_files[path] = content

    def run(self, cmd: str, **kwargs: Any) -> Any:
        self.ran_command = (cmd, kwargs)
        if isinstance(self._run_outcome, BaseException):
            raise self._run_outcome
        return self._run_outcome

    def kill(self) -> None:
        self.killed = True


def test_normalize_e2b_command_rewrites_pytest() -> None:
    assert normalize_e2b_command(["pytest", "-q", "tests/t.py"]) == [
        "python3",
        "-m",
        "pytest",
        "-q",
        "tests/t.py",
    ]
    assert normalize_e2b_command(["python3", "-c", "print(1)"]) == [
        "python3",
        "-c",
        "print(1)",
    ]


def test_e2b_sandbox_writes_runs_and_kills_microvm() -> None:
    fake_sb = FakeE2BSandbox(FakeE2BResult(exit_code=0, stdout="3 passed\n"))
    create_kwargs: list[dict[str, Any]] = []

    def factory(**kwargs: Any) -> FakeE2BSandbox:
        create_kwargs.append(kwargs)
        return fake_sb

    provider = E2BSandboxProvider(
        SandboxConfig(timeout_seconds=60),
        api_key="e2b_test",
        template="py-pytest",
        sandbox_factory=factory,
    )
    res = provider.run({"src/a.py": "x = 1\n"}, ["pytest", "-q"], timeout_seconds=120)

    assert res.exit_code == 0
    assert res.timed_out is False
    assert res.command == ["python3", "-m", "pytest", "-q"]
    assert create_kwargs[0]["template"] == "py-pytest"
    assert create_kwargs[0]["timeout"] == 75
    assert fake_sb.written_files["/home/user/workspace/src/a.py"] == "x = 1\n"
    assert fake_sb.ran_command is not None
    assert fake_sb.ran_command[0] == "python3 -m pytest -q"
    assert fake_sb.ran_command[1]["timeout"] == 60
    assert fake_sb.killed is True


def test_e2b_sandbox_handles_nonzero_exit_and_kills() -> None:
    fake_sb = FakeE2BSandbox(FakeCommandExit(1, stdout="1 failed\n", stderr=""))
    provider = E2BSandboxProvider(sandbox_factory=lambda **_kw: fake_sb)
    res = provider.run({"a.py": "pass\n"}, ["pytest", "-q"])
    assert res.exit_code == 1
    assert res.timed_out is False
    assert res.stdout == "1 failed\n"
    assert fake_sb.killed is True


def test_e2b_sandbox_handles_timeout_truncates_and_kills() -> None:
    fake_sb = FakeE2BSandbox(TimeoutError("command timed out"))
    provider = E2BSandboxProvider(
        SandboxConfig(max_output_bytes=1024),
        sandbox_factory=lambda **_kw: fake_sb,
    )
    res = provider.run({"a.py": "pass\n"}, ["python3", "a.py"])
    assert res.timed_out is True
    assert res.exit_code == 124
    assert fake_sb.killed is True

    big_sb = FakeE2BSandbox(FakeE2BResult(exit_code=0, stdout="a" * 2048))
    big_provider = E2BSandboxProvider(
        SandboxConfig(max_output_bytes=1024),
        sandbox_factory=lambda **_kw: big_sb,
    )
    big_res = big_provider.run({"a.py": "pass\n"}, ["python3", "a.py"])
    assert "[truncated to 1024 bytes]" in big_res.stdout
    assert big_sb.killed is True


def test_e2b_sandbox_rejects_traversal_before_creating_microvm() -> None:
    called = False

    def factory(**_kw: Any) -> FakeE2BSandbox:
        nonlocal called
        called = True
        return FakeE2BSandbox(FakeE2BResult())

    provider = E2BSandboxProvider(sandbox_factory=factory)
    with pytest.raises(SandboxPathError):
        provider.run({"../escape.py": "x"}, ["pytest"])
    assert called is False


def test_e2b_sandbox_kills_on_unexpected_exception() -> None:
    fake_sb = FakeE2BSandbox(RuntimeError("boom"))
    provider = E2BSandboxProvider(sandbox_factory=lambda **_kw: fake_sb)
    with pytest.raises(RuntimeError, match="boom"):
        provider.run({"a.py": "pass\n"}, ["pytest"])
    assert fake_sb.killed is True


def test_sandbox_factory_selects_provider() -> None:
    docker_sb = build_sandbox_provider(Settings(_env_file=None, sandbox_provider="docker"))  # type: ignore[call-arg]
    assert isinstance(docker_sb, DockerSandboxProvider)
    e2b_sb = build_sandbox_provider(
        Settings(_env_file=None, sandbox_provider="e2b", e2b_api_key="e2b_k")  # type: ignore[call-arg]
    )
    assert isinstance(e2b_sb, E2BSandboxProvider)
    assert e2b_sb.is_available() is True
