from __future__ import annotations

from typing import Any

import pytest
from docker.errors import APIError
from requests.exceptions import ReadTimeout

from sandbox.base import SandboxConfig, SandboxPathError
from sandbox.docker_impl import SANDBOX_LABEL, DockerSandboxProvider, validate_relative_path


class FakeContainer:
    def __init__(
        self,
        *,
        wait_response: dict[str, Any] | None = None,
        wait_exc: BaseException | None = None,
        stdout: bytes = b"ok\n",
        stderr: bytes = b"",
        kill_exc: BaseException | None = None,
    ) -> None:
        self._wait_response = wait_response or {"StatusCode": 0}
        self._wait_exc = wait_exc
        self._stdout = stdout
        self._stderr = stderr
        self._kill_exc = kill_exc
        self.events: list[str] = []
        self.archive_args: tuple[str, bytes] | None = None
        self.wait_timeout: int | None = None
        self.removed_force: bool | None = None

    def put_archive(self, path: str, data: bytes) -> bool:
        self.events.append("put_archive")
        self.archive_args = (path, data)
        return True

    def start(self) -> None:
        self.events.append("start")

    def wait(self, timeout: int | None = None) -> dict[str, Any]:
        self.events.append("wait")
        self.wait_timeout = timeout
        if self._wait_exc is not None:
            raise self._wait_exc
        return self._wait_response

    def kill(self) -> None:
        self.events.append("kill")
        if self._kill_exc is not None:
            raise self._kill_exc

    def logs(self, *, stdout: bool = False, stderr: bool = False) -> bytes:
        self.events.append("logs_stdout" if stdout else "logs_stderr")
        return self._stdout if stdout else self._stderr

    def remove(self, *, force: bool = False) -> None:
        self.events.append("remove")
        self.removed_force = force


class FakeDockerClient:
    def __init__(self, container: FakeContainer) -> None:
        self.container = container
        self.create_kwargs: dict[str, Any] | None = None
        self.containers = self

    def ping(self) -> bool:
        return True

    def create(self, **kwargs: Any) -> FakeContainer:
        self.create_kwargs = kwargs
        return self.container


def test_docker_sandbox_applies_isolation_limits_and_cleanup() -> None:
    container = FakeContainer(wait_response={"StatusCode": 0}, stdout=b"passed\n", stderr=b"")
    client = FakeDockerClient(container)
    provider = DockerSandboxProvider(SandboxConfig(timeout_seconds=60), docker_client=client)

    result = provider.run(
        {"src/app.py": "x = 1\n"},
        ["pytest", "-q"],
        timeout_seconds=90,
    )

    assert result.exit_code == 0
    assert result.timed_out is False
    assert result.stdout == "passed\n"
    assert client.create_kwargs is not None
    assert client.create_kwargs["network_disabled"] is True
    assert client.create_kwargs["mem_limit"] == "256m"
    assert client.create_kwargs["memswap_limit"] == "256m"
    assert client.create_kwargs["nano_cpus"] == 500_000_000
    assert client.create_kwargs["pids_limit"] == 64
    assert client.create_kwargs["cap_drop"] == ["ALL"]
    assert client.create_kwargs["security_opt"] == ["no-new-privileges:true"]
    assert client.create_kwargs["user"] == "1000:1000"
    assert client.create_kwargs["labels"] == SANDBOX_LABEL
    assert container.wait_timeout == 60
    assert container.removed_force is True
    assert container.events == [
        "put_archive",
        "start",
        "wait",
        "logs_stdout",
        "logs_stderr",
        "remove",
    ]


def test_docker_sandbox_kills_before_logs_on_timeout_and_removes() -> None:
    container = FakeContainer(wait_exc=ReadTimeout("read timed out"), stdout=b"partial\n")
    client = FakeDockerClient(container)
    provider = DockerSandboxProvider(SandboxConfig(timeout_seconds=30), docker_client=client)

    result = provider.run({"hang.py": "while True: pass\n"}, ["python", "hang.py"])

    assert result.timed_out is True
    assert result.exit_code == 124
    assert result.stdout == "partial\n"
    assert container.removed_force is True
    assert container.events.index("kill") < container.events.index("logs_stdout")
    assert container.events.index("kill") < container.events.index("logs_stderr")
    assert container.events[-1] == "remove"


def test_docker_sandbox_ignores_already_stopped_container_on_kill() -> None:
    container = FakeContainer(
        wait_exc=ReadTimeout("timed out"),
        kill_exc=APIError("container not running", response=type("R", (), {"status_code": 409})()),
    )
    client = FakeDockerClient(container)
    provider = DockerSandboxProvider(SandboxConfig(timeout_seconds=10), docker_client=client)

    result = provider.run({"a.py": "pass\n"}, ["python", "a.py"])
    assert result.timed_out is True
    assert container.removed_force is True


def test_docker_sandbox_cleans_up_on_unexpected_error() -> None:
    container = FakeContainer(wait_exc=RuntimeError("boom"))
    client = FakeDockerClient(container)
    provider = DockerSandboxProvider(docker_client=client)

    with pytest.raises(RuntimeError, match="boom"):
        provider.run({"a.py": "pass\n"}, ["python", "a.py"])

    assert container.removed_force is True


@pytest.mark.parametrize("bad_path", ["../escape.py", "/etc/passwd", "a/../../b.py", "", "a\\b.py"])
def test_validate_relative_path_rejects_unsafe_paths(bad_path: str) -> None:
    with pytest.raises(SandboxPathError):
        validate_relative_path(bad_path)


def test_docker_sandbox_truncates_large_output() -> None:
    big = b"x" * 2048
    container = FakeContainer(stdout=big, stderr=big)
    client = FakeDockerClient(container)
    provider = DockerSandboxProvider(SandboxConfig(max_output_bytes=1024), docker_client=client)

    result = provider.run({"a.py": "pass\n"}, ["python", "a.py"])
    assert "[truncated to 1024 bytes]" in result.stdout
    assert "[truncated to 1024 bytes]" in result.stderr
