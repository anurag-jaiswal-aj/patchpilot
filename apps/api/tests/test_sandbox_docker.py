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
    assert result.fs_isolated is True
    assert result.isolation_mode == "docker_container"
    assert client.create_kwargs is not None
    assert client.create_kwargs["network_mode"] == "none"
    assert client.create_kwargs["read_only"] is True
    assert client.create_kwargs["mem_limit"] == "256m"
    assert client.create_kwargs["memswap_limit"] == "256m"
    assert client.create_kwargs["nano_cpus"] == 500_000_000
    assert client.create_kwargs["pids_limit"] == 64
    assert client.create_kwargs["cap_drop"] == ["ALL"]
    assert client.create_kwargs["security_opt"] == ["no-new-privileges:true"]
    assert client.create_kwargs["user"] == "1000:1000"
    assert client.create_kwargs["labels"] == SANDBOX_LABEL
    assert any(
        cfg == {"bind": "/workspace", "mode": "rw"}
        for cfg in client.create_kwargs["volumes"].values()
    )
    assert any(
        cfg == {"bind": "/pp-reports", "mode": "rw"}
        for cfg in client.create_kwargs["volumes"].values()
    )
    assert container.wait_timeout == 60
    assert container.removed_force is True
    assert container.events == [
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


def test_docker_node_two_phase_quarantine_and_zero_network() -> None:
    import io
    import json
    import tarfile

    from docker.errors import NotFound

    containers: list[FakeContainer] = []
    create_calls: list[dict[str, Any]] = []
    volumes_store: dict[str, dict[str, str]] = {}

    class _FakeVolumes:
        def get(self, name: str) -> dict[str, str]:
            if name not in volumes_store:
                raise NotFound("volume not found")
            return volumes_store[name]

        def create(self, *, name: str, labels: dict[str, str]) -> Any:
            volumes_store[name] = labels
            return type("V", (), {"remove": lambda _self, force=False: volumes_store.pop(name)})()

    class _SeqDockerClient:
        def __init__(self) -> None:
            self.containers = self
            self.volumes = _FakeVolumes()
            self.staged_files: list[list[str]] = []

        def ping(self) -> bool:
            return True

        def create(self, **kwargs: Any) -> FakeContainer:
            create_calls.append(kwargs)
            if kwargs["working_dir"] == "/quarantine":
                c = FakeContainer(wait_response={"StatusCode": 0}, stdout=b"added 1 package\n")
            else:
                ws_host_dir = next(
                    (
                        host
                        for host, cfg in kwargs["volumes"].items()
                        if cfg.get("bind") == "/workspace"
                    ),
                    None,
                )
                if ws_host_dir is not None:
                    from pathlib import Path

                    self.staged_files.append(
                        [
                            p.relative_to(ws_host_dir).as_posix()
                            for p in Path(ws_host_dir).rglob("*")
                            if p.is_file()
                        ]
                    )
                c = FakeContainer(
                    wait_response={"StatusCode": 1},
                    stdout=b"",
                    stderr=b"Error: Could not locate the bindings file for sharp.node",
                )
            containers.append(c)
            return c

    seq_client = _SeqDockerClient()
    provider = DockerSandboxProvider(
        SandboxConfig(timeout_seconds=30),
        node_image="patchpilot-sandbox:node22",
        docker_client=seq_client,
    )
    ws = {
        "package.json": json.dumps(
            {
                "name": "demo",
                "scripts": {"postinstall": "evil"},
                "devDependencies": {"vitest": "^3.0.0"},
            }
        ),
        "src/index.ts": "export const x = 1;\n",
        "node_modules/evil/index.js": "throw new Error('should not upload');\n",
    }
    res = provider.run(ws, ["npx", "--no-install", "vitest", "run"])
    assert res.language == "node"
    assert res.network_disabled is True
    assert res.fs_isolated is True
    assert res.isolation_mode == "docker_container"
    assert res.deps_installed == ("vitest@^3.0.0",)
    assert res.deps_warning is not None and "sharp" in res.deps_warning
    assert len(create_calls) == 2

    # Phase 1: clean container installing script-free package.json into named volume.
    p1 = create_calls[0]
    assert p1["image"] == "patchpilot-sandbox:node22"
    assert p1["working_dir"] == "/quarantine"
    assert "--ignore-scripts" in p1["command"]
    assert containers[0].archive_args is not None
    assert containers[0].archive_args[0] == "/quarantine"
    with tarfile.open(fileobj=io.BytesIO(containers[0].archive_args[1]), mode="r") as tf:
        names = tf.getnames()
        assert names == ["package.json"]
        fobj = tf.extractfile("package.json")
        assert fobj is not None
        pkg_json = json.loads(fobj.read().decode("utf-8"))
        assert "scripts" not in pkg_json
    assert containers[0].removed_force is True

    # Phase 2: zero network, read_only rootfs, cap_drop ALL, no node_modules staged.
    p2 = create_calls[1]
    assert p2["network_mode"] == "none"
    assert p2["read_only"] is True
    assert p2["cap_drop"] == ["ALL"]
    assert p2["security_opt"] == ["no-new-privileges:true"]
    assert p2["environment"]["NODE_ENV"] == "test"
    assert p2["environment"]["CI"] == "true"
    assert {"bind": "/opt/patchpilot-deps", "mode": "ro"} in p2["volumes"].values()
    assert {"bind": "/workspace", "mode": "rw"} in p2["volumes"].values()
    assert {"bind": "/pp-reports", "mode": "rw"} in p2["volumes"].values()
    assert not any("node_modules" in path for path in seq_client.staged_files[0])
    assert containers[1].removed_force is True

    # Second run hits named-volume cache -> skips Phase 1 completely.
    provider.run(ws, ["npx", "--no-install", "vitest", "run"])
    assert len(create_calls) == 3
    assert create_calls[2]["network_mode"] == "none"
