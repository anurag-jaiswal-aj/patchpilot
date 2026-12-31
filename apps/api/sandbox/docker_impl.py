from __future__ import annotations

import io
import logging
import tarfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

import docker
from docker.errors import APIError, DockerException, NotFound
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import ReadTimeout

from sandbox.base import ExecutionResult, SandboxConfig, SandboxPathError, SandboxProvider

logger = logging.getLogger(__name__)

SANDBOX_LABEL = {"patchpilot.sandbox": "true"}


def validate_relative_path(raw_path: str) -> PurePosixPath:
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise SandboxPathError(f"Invalid sandbox file path: {raw_path!r}")
    path = PurePosixPath(raw_path)
    if path.is_absolute() or path == PurePosixPath(".") or ".." in path.parts:
        raise SandboxPathError(f"Unsafe sandbox file path: {raw_path!r}")
    return path


def _build_tar_archive(files: Mapping[str, str]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for raw_path, content in sorted(files.items()):
            rel_path = validate_relative_path(raw_path)
            payload = content.encode("utf-8")
            info = tarfile.TarInfo(name=rel_path.as_posix())
            info.type = tarfile.REGTYPE
            info.mode = 0o644
            info.uid = 1000
            info.gid = 1000
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _truncate_output(raw: bytes | str, max_bytes: int) -> str:
    data = raw if isinstance(raw, bytes) else raw.encode("utf-8", errors="replace")
    if len(data) <= max_bytes:
        return data.decode("utf-8", errors="replace")
    clipped = data[:max_bytes].decode("utf-8", errors="replace")
    return f"{clipped}\n... [truncated to {max_bytes} bytes]"


def _is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, (ReadTimeout, TimeoutError)):
        return True
    if isinstance(exc, RequestsConnectionError):
        return "timed out" in str(exc).lower()
    return False


class DockerSandboxProvider(SandboxProvider):
    def __init__(
        self,
        config: SandboxConfig | None = None,
        *,
        docker_client: Any | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config or SandboxConfig()
        self._docker_client = docker_client
        self._clock = clock

    def _client(self) -> Any:
        if self._docker_client is None:
            self._docker_client = docker.from_env()
        return self._docker_client

    def is_available(self) -> bool:
        try:
            self._client().ping()
            return True
        except (DockerException, OSError):
            return False

    def run(
        self,
        files: Mapping[str, str],
        command: Sequence[str],
        *,
        timeout_seconds: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        cmd = list(command)
        if not cmd:
            raise ValueError("Sandbox command must not be empty")

        requested_timeout = (
            self._config.timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        effective_timeout = max(1, min(requested_timeout, self._config.timeout_seconds, 60))
        tar_bytes = _build_tar_archive(files)
        container_env: dict[str, str] = {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "TMPDIR": "/tmp",
            "PYTHONPATH": self._config.workdir,
        }
        if env:
            container_env.update(env)

        started_at = self._clock()
        container: Any | None = None
        timed_out = False
        exit_code = 1
        stdout_raw: bytes | str = b""
        stderr_raw: bytes | str = b""

        try:
            container = self._client().containers.create(
                image=self._config.image,
                command=cmd,
                working_dir=self._config.workdir,
                user=self._config.user,
                network_disabled=True,
                mem_limit=self._config.mem_limit,
                memswap_limit=self._config.mem_limit,
                nano_cpus=self._config.nano_cpus,
                pids_limit=self._config.pids_limit,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                tmpfs={"/tmp": f"rw,nosuid,nodev,size={self._config.tmpfs_size}"},
                environment=container_env,
                labels=dict(SANDBOX_LABEL),
            )
            container.put_archive(self._config.workdir, tar_bytes)
            container.start()

            try:
                wait_response = container.wait(timeout=effective_timeout)
                exit_code = int(wait_response.get("StatusCode", 1))
            except Exception as exc:
                if not _is_timeout_error(exc):
                    raise
                timed_out = True
                exit_code = 124
                self._kill_container(container)

            stdout_raw = container.logs(stdout=True, stderr=False)
            stderr_raw = container.logs(stdout=False, stderr=True)
        finally:
            if container is not None:
                self._remove_container(container)

        duration = max(0.0, self._clock() - started_at)
        return ExecutionResult(
            command=cmd,
            exit_code=exit_code,
            stdout=_truncate_output(stdout_raw, self._config.max_output_bytes),
            stderr=_truncate_output(stderr_raw, self._config.max_output_bytes),
            timed_out=timed_out,
            duration_seconds=duration,
        )

    @staticmethod
    def _kill_container(container: Any) -> None:
        try:
            container.kill()
        except NotFound:
            return
        except APIError as exc:
            status_code = getattr(exc, "status_code", None)
            if status_code in (404, 409):
                return
            logger.warning("Unexpected error killing timed-out sandbox container: %s", exc)

    @staticmethod
    def _remove_container(container: Any) -> None:
        try:
            container.remove(force=True)
        except NotFound:
            return
        except DockerException as exc:
            logger.warning("Failed to remove sandbox container: %s", exc)
