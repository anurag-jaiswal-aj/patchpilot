from __future__ import annotations

import logging
import shlex
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

from sandbox.base import ExecutionResult, SandboxConfig, SandboxProvider
from sandbox.docker_impl import _is_timeout_error, _truncate_output, validate_relative_path

logger = logging.getLogger(__name__)

_E2B_WORKDIR = "/home/user/workspace"


def normalize_e2b_command(command: Sequence[str]) -> list[str]:
    cmd = list(command)
    if not cmd:
        raise ValueError("Sandbox command must not be empty")
    if cmd[0] == "pytest":
        return ["python3", "-m", "pytest", *cmd[1:]]
    return cmd


def _default_sandbox_factory(
    *,
    timeout: int,
    api_key: str | None,
    template: str | None,
) -> Any:
    from e2b import Sandbox

    kwargs: dict[str, Any] = {"timeout": timeout, "allow_internet_access": False}
    if api_key:
        kwargs["api_key"] = api_key
    if template:
        kwargs["template"] = template
    return Sandbox.create(**kwargs)


def _is_command_exit_error(exc: BaseException) -> bool:
    if isinstance(getattr(exc, "exit_code", None), int):
        return True
    return type(exc).__name__ == "CommandExitException"


def _command_exit_code(exc: BaseException) -> int:
    for attr in ("exit_code", "status_code"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    return 1


class E2BSandboxProvider(SandboxProvider):
    def __init__(
        self,
        config: SandboxConfig | None = None,
        *,
        api_key: str | None = None,
        template: str | None = None,
        sandbox_factory: Callable[..., Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config or SandboxConfig()
        self._api_key = api_key
        self._template = template
        self._sandbox_factory = sandbox_factory or _default_sandbox_factory
        self._has_injected_factory = sandbox_factory is not None
        self._clock = clock

    def is_available(self) -> bool:
        return bool(self._api_key) or self._has_injected_factory

    def run(
        self,
        files: Mapping[str, str],
        command: Sequence[str],
        *,
        timeout_seconds: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        cmd = normalize_e2b_command(command)
        requested_timeout = (
            self._config.timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        effective_timeout = max(1, min(requested_timeout, self._config.timeout_seconds, 60))

        # Validate every file path before spinning up a billable Firecracker microVM.
        validated_files: list[tuple[str, str]] = []
        for raw_path, content in sorted(files.items()):
            rel_path = validate_relative_path(raw_path)
            target = (PurePosixPath(_E2B_WORKDIR) / rel_path).as_posix()
            validated_files.append((target, content))

        envs: dict[str, str] = {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "PYTHONPATH": _E2B_WORKDIR,
        }
        if env:
            envs.update(env)

        started_at = self._clock()
        sandbox: Any | None = None
        timed_out = False
        exit_code = 1
        stdout_raw: bytes | str = ""
        stderr_raw: bytes | str = ""

        try:
            sandbox = self._sandbox_factory(
                timeout=effective_timeout + 15,
                api_key=self._api_key,
                template=self._template,
            )
            for target_path, content in validated_files:
                sandbox.files.write(target_path, content)

            try:
                result = sandbox.commands.run(
                    shlex.join(cmd),
                    cwd=_E2B_WORKDIR,
                    timeout=effective_timeout,
                    envs=envs,
                )
                exit_code = int(getattr(result, "exit_code", 0))
                stdout_raw = getattr(result, "stdout", "") or ""
                stderr_raw = getattr(result, "stderr", "") or ""
            except Exception as exc:
                if _is_command_exit_error(exc):
                    exit_code = _command_exit_code(exc)
                    stdout_raw = getattr(exc, "stdout", "") or ""
                    stderr_raw = getattr(exc, "stderr", "") or ""
                elif _is_timeout_error(exc) or "timeout" in type(exc).__name__.lower():
                    timed_out = True
                    exit_code = 124
                    stdout_raw = getattr(exc, "stdout", "") or ""
                    stderr_raw = getattr(exc, "stderr", "") or str(exc)
                else:
                    raise
        finally:
            if sandbox is not None:
                self._kill_sandbox(sandbox)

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
    def _kill_sandbox(sandbox: Any) -> None:
        try:
            sandbox.kill()
        except Exception as exc:
            logger.warning("Failed to kill E2B sandbox cleanly: %s", exc)
