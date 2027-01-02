from __future__ import annotations

import contextlib
import logging
import os
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from agent.languages import validate_node_test_command
from agent.test_reports import (
    MAX_REPORT_BYTES,
    ReportFormat,
    TestReportSummary,
    inject_report_args,
    parse_test_report,
)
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


_NODE_BIN_PATHS = frozenset({"./node_modules/.bin/vitest", "./node_modules/.bin/jest"})


def _normalize_ci_command(command: Sequence[str], *, python_bin: str | None) -> list[str]:
    cmd = list(command)
    if not cmd:
        raise ValueError("Sandbox command must not be empty")
    if cmd[0] == "pytest":
        interpreter = python_bin or sys.executable
        return [interpreter, "-m", "pytest", *cmd[1:]]
    if cmd[0] in {"npx", "npm", "node"} or cmd[0] in _NODE_BIN_PATHS:
        return validate_node_test_command(cmd)
    if cmd[0] in {"vitest", "jest"}:
        return validate_node_test_command(["npx", "--no-install", *cmd])
    return cmd


_ProbeRunner = Callable[..., subprocess.CompletedProcess[bytes]]


_ProbeKind = Literal[
    "unprivileged_pid_netns",
    "sudo_nobody_pid_netns",
    "sudo_user_pid_netns",
]

_NOBODY_UID = 65534
_NOBODY_GID = 65534

_SENSITIVE_ENV_NAMES = frozenset(
    {
        "GITHUB_TOKEN",
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "PATCHPILOT_API_TOKEN",
        "PATCHPILOT_SIGNING_PRIVATE_KEY",
        "E2B_API_KEY",
        "VERCEL_TOKEN",
        "DATABASE_URL",
        "DATABASE_URL_UNPOOLED",
    }
)


def _build_netns_probes(uid: int, gid: int) -> list[tuple[_ProbeKind, tuple[str, ...]]]:
    return [
        (
            "unprivileged_pid_netns",
            (
                "unshare",
                "--user",
                "--map-root-user",
                "--net",
                "--pid",
                "--fork",
                "--mount-proc",
                "--",
                "setpriv",
                "--no-new-privs",
                "--",
            ),
        ),
        (
            "unprivileged_pid_netns",
            (
                "unshare",
                "--user",
                "--map-root-user",
                "--net",
                "--pid",
                "--fork",
                "--mount-proc",
                "--",
            ),
        ),
        (
            "sudo_nobody_pid_netns",
            (
                "sudo",
                "-n",
                "unshare",
                "--net",
                "--pid",
                "--fork",
                "--mount-proc",
                "--",
                "setpriv",
                f"--reuid={_NOBODY_UID}",
                f"--regid={_NOBODY_GID}",
                "--clear-groups",
                "--no-new-privs",
                "--",
            ),
        ),
        (
            "sudo_user_pid_netns",
            (
                "sudo",
                "-n",
                "unshare",
                "--net",
                "--pid",
                "--fork",
                "--mount-proc",
                "--",
                "setpriv",
                f"--reuid={uid}",
                f"--regid={gid}",
                "--clear-groups",
                "--no-new-privs",
                "--",
            ),
        ),
    ]


def _read_safe_report_file(
    report_path: Path, report_format: ReportFormat
) -> TestReportSummary | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(report_path), flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_REPORT_BYTES:
            return None
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(MAX_REPORT_BYTES + 1)
        if len(raw) > MAX_REPORT_BYTES:
            return None
        return parse_test_report(raw.decode("utf-8", errors="replace"), report_format)
    except OSError:
        return None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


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
        self._netns_cache: dict[str, tuple[_ProbeKind | None, tuple[str, ...] | None]] = {}

    def _run_probe(self, cmd: list[str], env: Mapping[str, str]) -> bool:
        try:
            completed: Any = self._probe_runner(
                cmd,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired, OSError):
            return False
        return bool(getattr(completed, "returncode", 1) == 0)

    def _detect_netns_wrapper(
        self,
        binary: str,
    ) -> tuple[_ProbeKind | None, tuple[str, ...] | None]:
        cached = self._netns_cache.get(binary)
        if cached is not None:
            return cached
        if not self._platform.startswith("linux"):
            result: tuple[_ProbeKind | None, tuple[str, ...] | None] = (None, None)
            self._netns_cache[binary] = result
            return result

        probe_env = build_scrubbed_env(workdir="/tmp", base_env=self._base_env)
        uid = os.getuid()
        gid = os.getgid()
        for kind, prefix in _build_netns_probes(uid, gid):
            if not self._run_probe([*prefix, "true"], probe_env):
                continue
            if kind == "sudo_nobody_pid_netns":
                nobody_env = {**probe_env, "HOME": "/tmp", "TMPDIR": "/tmp"}
                env_pairs = [f"{k}={v}" for k, v in sorted(nobody_env.items())]
                if not self._run_probe(
                    [*prefix, "env", "-i", *env_pairs, binary, "--version"],
                    nobody_env,
                ):
                    logger.info(
                        "Skipping sudo_nobody_pid_netns: binary %r not executable by nobody",
                        binary,
                    )
                    continue
            logger.info("CI runner enabled linux_pid_netns isolation via %s probe", kind)
            result = (kind, prefix)
            self._netns_cache[binary] = result
            return result
        logger.warning(
            "CI runner linux_pid_netns probes unavailable; would fall back to host_process"
        )
        result = (None, None)
        self._netns_cache[binary] = result
        return result

    def _wrap_command_with_netns(
        self,
        cmd: list[str],
        scrubbed_env: Mapping[str, str],
        kind: _ProbeKind | None,
        prefix: tuple[str, ...] | None,
    ) -> list[str]:
        if kind is None or prefix is None:
            return cmd
        if kind in {"sudo_nobody_pid_netns", "sudo_user_pid_netns"}:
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

    def _must_enforce_isolation(self) -> bool:
        if self._require_network_isolation:
            return True
        source = os.environ if self._base_env is None else self._base_env
        if source.get("PATCHPILOT_ALLOW_UNISOLATED_HOST", "").lower() == "true":
            return False
        in_ci = source.get("GITHUB_ACTIONS", "").lower() == "true"
        has_sensitive = any(bool(source.get(name)) for name in _SENSITIVE_ENV_NAMES)
        return in_ci or has_sensitive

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
        netns_kind, netns_prefix = self._detect_netns_wrapper(cmd[0])
        network_disabled = netns_prefix is not None
        isolation_mode: Literal["linux_pid_netns", "host_process"] = (
            "linux_pid_netns" if network_disabled else "host_process"
        )
        if self._must_enforce_isolation() and not network_disabled:
            raise PermissionError(
                "Kernel PID+network isolation (linux_pid_netns) is required (CI/sensitive env "
                "or policy/config), but unshare PID+NET namespace probes failed. Refusing to "
                "execute untrusted code in host_process where /proc/<ppid>/environ is readable."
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
        test_report: TestReportSummary | None = None
        report_format: ReportFormat | None = None

        with (
            tempfile.TemporaryDirectory(
                prefix="patchpilot-ci-",
                ignore_cleanup_errors=True,
            ) as tmpdir,
            tempfile.TemporaryDirectory(
                prefix="patchpilot-report-",
                ignore_cleanup_errors=True,
            ) as report_dir,
        ):
            root_path = Path(tmpdir).resolve()
            report_dir_path = Path(report_dir).resolve()
            is_nobody = netns_kind == "sudo_nobody_pid_netns"
            if is_nobody:
                os.chmod(root_path, 0o755)
                os.chmod(report_dir_path, 0o777)
            for raw_path, content in sorted(files.items()):
                rel_path = validate_relative_path(raw_path)
                target = (root_path / rel_path).resolve()
                if not target.is_relative_to(root_path) or target == root_path:
                    raise SandboxPathError(f"Unsafe sandbox target path: {raw_path!r}")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                if is_nobody:
                    # Ensure parent dirs are traversable and files readable by UID 65534.
                    parent = target.parent
                    while parent != root_path:
                        os.chmod(parent, 0o755)
                        parent = parent.parent
                    os.chmod(target, 0o644)

            nonce = secrets.token_hex(12)
            ext = "json" if any(t == "jest" for t in cmd[:3]) else "xml"
            report_path = report_dir_path / f"pp-report-{nonce}.{ext}"
            run_cmd, report_format = inject_report_args(cmd, str(report_path))

            extra_env: dict[str, str] = dict(env) if env else {}
            if is_nobody:
                # Give nobody a private writable temp/home dir without touching host HOME.
                extra_env.setdefault("HOME", "/tmp")
                extra_env.setdefault("TMPDIR", "/tmp")
                extra_env.setdefault("XDG_CACHE_HOME", "/tmp")
            scrubbed_env = build_scrubbed_env(
                workdir=str(root_path),
                base_env=self._base_env,
                extra_env=extra_env or None,
            )
            exec_cmd = self._wrap_command_with_netns(
                run_cmd, scrubbed_env, netns_kind, netns_prefix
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
                    if netns_kind in {"sudo_nobody_pid_netns", "sudo_user_pid_netns"}:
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
            finally:
                if report_format is not None and not timed_out:
                    test_report = _read_safe_report_file(report_path, report_format)
                with contextlib.suppress(OSError):
                    report_path.unlink(missing_ok=True)

        report_missing = bool(
            report_format is not None
            and exit_code == 0
            and not timed_out
            and test_report is None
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
            test_report=test_report,
            report_missing=report_missing,
        )
