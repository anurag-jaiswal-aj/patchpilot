from __future__ import annotations

import contextlib
import logging
import os
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from sandbox.base import ExecutionResult, SandboxConfig, SandboxPathError, SandboxProvider
from sandbox.docker_impl import _truncate_output, validate_relative_path

logger = logging.getLogger(__name__)

_SAFE_ENV_KEYS = ("PATH", "HOME", "VIRTUAL_ENV", "LANG", "LC_ALL", "TMPDIR")
TARGET_PYTHON_ENV = "PATCHPILOT_TARGET_PYTHON"
TARGET_PATH_ENV = "PATCHPILOT_TARGET_PATH"
TARGET_VIRTUAL_ENV = "PATCHPILOT_TARGET_VIRTUAL_ENV"


def build_scrubbed_env(
    *,
    workdir: str,
    base_env: Mapping[str, str] | None = None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Construct a secret-scrubbed allowlist environment for CI runner subprocesses."""
    source = os.environ if base_env is None else base_env
    scrubbed: dict[str, str] = {}

    for key in _SAFE_ENV_KEYS:
        val = source.get(key)
        if val is not None:
            scrubbed[key] = val

    # Prefer consumer repo PATH / VIRTUAL_ENV captured before `uv run` activates PatchPilot's venv.
    if TARGET_PATH_ENV in source and source[TARGET_PATH_ENV]:
        scrubbed["PATH"] = source[TARGET_PATH_ENV]
    if TARGET_VIRTUAL_ENV in source:
        if source[TARGET_VIRTUAL_ENV]:
            scrubbed["VIRTUAL_ENV"] = source[TARGET_VIRTUAL_ENV]
        else:
            scrubbed.pop("VIRTUAL_ENV", None)

    scrubbed["PYTHONDONTWRITEBYTECODE"] = "1"
    scrubbed["PYTHONUNBUFFERED"] = "1"
    scrubbed["PYTHONPATH"] = workdir

    if extra_env:
        scrubbed.update(extra_env)
    return scrubbed


_SHELL_META_CHARS = frozenset({";", "|", "&", "`", "$", "<", ">", "\n", "\r", "\x00"})
_NODE_BIN_PATHS = frozenset({"./node_modules/.bin/vitest", "./node_modules/.bin/jest"})


def _validate_node_ci_command(cmd: list[str]) -> list[str]:
    for token in cmd:
        if any(ch in _SHELL_META_CHARS for ch in token):
            raise ValueError(f"Disallowed shell character in command token: {token!r}")
    head = cmd[0]
    if head == "node":
        raise ValueError("Direct 'node' execution (e.g. node -e) is forbidden in CI runner")
    if head == "npm":
        if cmd not in (["npm", "test"], ["npm", "run", "test"]):
            raise ValueError(f"Only 'npm test' is allowed for npm commands, got {cmd!r}")
        return cmd
    if head == "npx":
        idx = 1
        if idx < len(cmd) and cmd[idx] == "--no-install":
            idx += 1
        if idx >= len(cmd) or cmd[idx] not in {"vitest", "jest"}:
            raise ValueError("Only 'npx [--no-install] vitest|jest ...' commands are allowed")
        return cmd
    if head in _NODE_BIN_PATHS:
        return cmd
    raise ValueError(f"Unsupported Node command in CI runner: {head!r}")


def _normalize_ci_command(command: Sequence[str], *, python_bin: str | None) -> list[str]:
    cmd = list(command)
    if not cmd:
        raise ValueError("Sandbox command must not be empty")
    if cmd[0] == "pytest":
        interpreter = python_bin or sys.executable
        return [interpreter, "-m", "pytest", *cmd[1:]]
    if cmd[0] in {"npx", "npm", "node"} or cmd[0] in _NODE_BIN_PATHS:
        return _validate_node_ci_command(cmd)
    if cmd[0] in {"vitest", "jest"}:
        return _validate_node_ci_command(["npx", "--no-install", *cmd])
    return cmd


_ProbeRunner = Callable[..., subprocess.CompletedProcess[bytes]]


def _build_netns_probes(
    uid: int, gid: int
) -> list[tuple[Literal["unprivileged", "sudo_setpriv"], tuple[str, ...]]]:
    return [
        ("unprivileged", ("unshare", "--user", "--map-root-user", "--net", "--")),
        (
            "sudo_setpriv",
            (
                "sudo",
                "-n",
                "unshare",
                "--net",
                "--",
                "setpriv",
                f"--reuid={uid}",
                f"--regid={gid}",
                "--clear-groups",
                "--",
            ),
        ),
    ]


class CIRunnerSandboxProvider(SandboxProvider):
    """Ephemeral GitHub Actions runner sandbox using a temp copy and scrubbed env."""

    def __init__(
        self,
        config: SandboxConfig | None = None,
        *,
        allow_host_exec: bool = False,
        require_network_isolation: bool = False,
        python_bin: str | None = None,
        base_env: Mapping[str, str] | None = None,
        clock: Callable[[], float] = time.monotonic,
        platform: str | None = None,
        probe_runner: _ProbeRunner | None = None,
    ) -> None:
        self._config = config or SandboxConfig()
        self._allow_host_exec = allow_host_exec
        self._require_network_isolation = require_network_isolation
        self._base_env = base_env
        resolved_python = python_bin
        if not resolved_python:
            env_source = os.environ if base_env is None else base_env
            resolved_python = env_source.get(TARGET_PYTHON_ENV) or None
        self._python_bin = resolved_python
        self._clock = clock
        self._platform = sys.platform if platform is None else platform
        self._probe_runner: _ProbeRunner = probe_runner or subprocess.run
        self._netns_probed = False
        self._netns_kind: Literal["unprivileged", "sudo_setpriv"] | None = None
        self._netns_prefix: tuple[str, ...] | None = None

    def _detect_netns_wrapper(
        self,
    ) -> tuple[Literal["unprivileged", "sudo_setpriv"] | None, tuple[str, ...] | None]:
        if self._netns_probed:
            return self._netns_kind, self._netns_prefix
        self._netns_probed = True
        if not self._platform.startswith("linux"):
            return None, None

        probe_env = build_scrubbed_env(workdir="/tmp", base_env=self._base_env)
        uid = os.getuid()
        gid = os.getgid()
        for kind, prefix in _build_netns_probes(uid, gid):
            probe_cmd = [*prefix, "true"]
            try:
                completed: Any = self._probe_runner(
                    probe_cmd,
                    env=probe_env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                )
            except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired, OSError):
                continue
            if getattr(completed, "returncode", 1) == 0:
                self._netns_kind = kind
                self._netns_prefix = prefix
                logger.info("CI runner enabled linux_netns isolation via %s probe", kind)
                return kind, prefix
        logger.warning("CI runner linux_netns probes unavailable; falling back to host_process")
        return None, None

    def _wrap_command_with_netns(
        self,
        cmd: list[str],
        scrubbed_env: Mapping[str, str],
        kind: Literal["unprivileged", "sudo_setpriv"] | None,
        prefix: tuple[str, ...] | None,
    ) -> list[str]:
        if kind is None or prefix is None:
            return cmd
        if kind == "sudo_setpriv":
            # Double-scrub inside setpriv after UID drop so sudo never leaks host secrets.
            env_pairs = [f"{k}={v}" for k, v in sorted(scrubbed_env.items())]
            return [*prefix, "env", "-i", *env_pairs, *cmd]
        return [*prefix, *cmd]

    def _is_permitted(self) -> bool:
        if self._allow_host_exec:
            return True
        source = os.environ if self._base_env is None else self._base_env
        return source.get("GITHUB_ACTIONS", "").lower() == "true"

    def is_available(self) -> bool:
        return self._is_permitted()

    def run(
        self,
        files: Mapping[str, str],
        command: Sequence[str],
        *,
        timeout_seconds: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        if not self._is_permitted():
            raise PermissionError(
                "CIRunnerSandboxProvider is restricted to GitHub Actions runners "
                "(GITHUB_ACTIONS=true) or explicit allow_host_exec=True."
            )

        cmd = _normalize_ci_command(command, python_bin=self._python_bin)
        netns_kind, netns_prefix = self._detect_netns_wrapper()
        network_disabled = netns_prefix is not None
        isolation_mode: Literal["linux_netns", "host_process"] = (
            "linux_netns" if network_disabled else "host_process"
        )
        if self._require_network_isolation and not network_disabled:
            raise PermissionError(
                "Kernel network isolation (linux_netns) is required by policy/config "
                "but neither unprivileged unshare nor sudo setpriv netns probe succeeded."
            )

        requested_timeout = (
            self._config.timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        effective_timeout = max(1, min(requested_timeout, self._config.timeout_seconds, 60))

        started_at = self._clock()
        timed_out = False
        exit_code = 1
        stdout_raw: bytes = b""
        stderr_raw: bytes = b""

        with tempfile.TemporaryDirectory(prefix="patchpilot-ci-") as tmpdir:
            root_path = Path(tmpdir).resolve()
            for raw_path, content in sorted(files.items()):
                rel_path = validate_relative_path(raw_path)
                target = (root_path / rel_path).resolve()
                if not target.is_relative_to(root_path) or target == root_path:
                    raise SandboxPathError(f"Unsafe sandbox target path: {raw_path!r}")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

            scrubbed_env = build_scrubbed_env(
                workdir=str(root_path),
                base_env=self._base_env,
                extra_env=env,
            )
            exec_cmd = self._wrap_command_with_netns(
                cmd, scrubbed_env, netns_kind, netns_prefix
            )

            proc = subprocess.Popen(
                exec_cmd,
                cwd=str(root_path),
                env=scrubbed_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            try:
                stdout_raw, stderr_raw = proc.communicate(timeout=effective_timeout)
                exit_code = int(proc.returncode if proc.returncode is not None else 1)
            except subprocess.TimeoutExpired:
                timed_out = True
                exit_code = 124
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    if netns_kind == "sudo_setpriv":
                        with contextlib.suppress(OSError):
                            self._probe_runner(
                                ["sudo", "-n", "kill", "-9", f"-{proc.pid}"],
                                env=scrubbed_env,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                timeout=5,
                                check=False,
                            )
                try:
                    stdout_raw, stderr_raw = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    stdout_raw, stderr_raw = b"", b""
                logger.warning(
                    "CI runner command timed out after %ds and was killed",
                    effective_timeout,
                )

        duration = max(0.0, self._clock() - started_at)
        return ExecutionResult(
            command=cmd,
            exit_code=exit_code,
            stdout=_truncate_output(stdout_raw, self._config.max_output_bytes),
            stderr=_truncate_output(stderr_raw, self._config.max_output_bytes),
            timed_out=timed_out,
            duration_seconds=duration,
            network_disabled=network_disabled,
            isolation_mode=isolation_mode,
        )
