from __future__ import annotations

import hashlib
import io
import logging
import secrets
import tarfile
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

import docker
from docker.errors import APIError, DockerException, ImageNotFound, NotFound
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import ReadTimeout

from agent.languages import detect_language, validate_node_test_command
from agent.test_reports import (
    MAX_REPORT_BYTES,
    ReportFormat,
    TestReportSummary,
    detect_report_format,
    inject_report_args,
    parse_test_report,
)
from sandbox.base import ExecutionResult, SandboxConfig, SandboxPathError, SandboxProvider
from sandbox.deps import (
    DependencyPlan,
    build_synthetic_package_json,
    detect_native_addon_failure,
    extract_node_dependency_plan,
)

logger = logging.getLogger(__name__)

SANDBOX_LABEL = {"patchpilot.sandbox": "true"}
NODE_CACHE_LABEL = {"patchpilot.sandbox.cache": "true"}
DEFAULT_DOCKER_NODE_IMAGE = "patchpilot-sandbox:node22"
_NODE_DEPS_MOUNT = "/opt/patchpilot-deps"
_NODE_INSTALL_CMD: tuple[str, ...] = (
    "npm",
    "install",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    "--legacy-peer-deps",
)


def validate_relative_path(raw_path: str) -> PurePosixPath:
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise SandboxPathError(f"Invalid sandbox file path: {raw_path!r}")
    path = PurePosixPath(raw_path)
    if path.is_absolute() or path == PurePosixPath(".") or ".." in path.parts:
        raise SandboxPathError(f"Unsafe sandbox file path: {raw_path!r}")
    return path


def _build_tar_archive(
    files: Mapping[str, str], *, skip_node_modules: bool = False
) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for raw_path, content in sorted(files.items()):
            rel_path = validate_relative_path(raw_path)
            if skip_node_modules and "node_modules" in rel_path.parts:
                continue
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


def _read_container_report(
    container: Any,
    report_path: str,
    report_format: ReportFormat,
) -> TestReportSummary | None:
    if not hasattr(container, "get_archive"):
        return None
    try:
        stream, _stat = container.get_archive(report_path)
        chunks: list[bytes] = []
        total = 0
        for chunk in stream:
            total += len(chunk)
            if total > MAX_REPORT_BYTES + 65_536:
                return None
            chunks.append(chunk)
        raw_tar = b"".join(chunks)
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:*") as archive:
            members = archive.getmembers()
            if len(members) != 1:
                return None
            member = members[0]
            if not member.isreg() or member.size > MAX_REPORT_BYTES:
                return None
            extracted = archive.extractfile(member)
            if extracted is None:
                return None
            payload = extracted.read(MAX_REPORT_BYTES + 1)
            if len(payload) > MAX_REPORT_BYTES:
                return None
            return parse_test_report(payload.decode("utf-8", errors="replace"), report_format)
    except (NotFound, APIError, DockerException, tarfile.TarError, OSError, ValueError):
        return None


class DockerSandboxProvider(SandboxProvider):
    def __init__(
        self,
        config: SandboxConfig | None = None,
        *,
        node_image: str = DEFAULT_DOCKER_NODE_IMAGE,
        docker_client: Any | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config or SandboxConfig()
        self._node_image = node_image.strip() or DEFAULT_DOCKER_NODE_IMAGE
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

    def _ensure_node_modules_volume(
        self, plan: DependencyPlan
    ) -> tuple[str | None, tuple[str, ...], str | None]:
        """Phase 1: install script-free synthetic package.json into a cached Docker volume."""
        if not plan.packages:
            return None, (), None

        synthetic_pkg = build_synthetic_package_json(plan)
        cache_key = hashlib.sha256(synthetic_pkg.encode("utf-8")).hexdigest()[:16]
        volume_name = f"patchpilot-nm-{cache_key}"
        client = self._client()
        try:
            client.volumes.get(volume_name)
            return volume_name, plan.packages, None
        except NotFound:
            pass

        volume: Any | None = None
        container: Any | None = None
        succeeded = False
        try:
            volume = client.volumes.create(name=volume_name, labels=dict(NODE_CACHE_LABEL))
            synthetic_tar = _build_tar_archive({"package.json": synthetic_pkg})
            # Phase 1 container mounts ONLY the named cache volume (ZERO untrusted repo files).
            container = client.containers.create(
                image=self._node_image,
                command=list(_NODE_INSTALL_CMD),
                working_dir="/quarantine",
                user=self._config.user,
                network_disabled=False,
                mem_limit="512m",
                memswap_limit="512m",
                nano_cpus=max(self._config.nano_cpus, 1_000_000_000),
                pids_limit=max(self._config.pids_limit, 128),
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                volumes={volume_name: {"bind": "/quarantine", "mode": "rw"}},
                tmpfs={"/tmp": "rw,nosuid,nodev,size=512m"},
                environment={
                    "HOME": "/tmp",
                    "CI": "true",
                    "NO_COLOR": "1",
                    "NPM_CONFIG_CACHE": "/tmp/npm-cache",
                },
                labels=dict(SANDBOX_LABEL),
            )
            container.put_archive("/quarantine", synthetic_tar)
            container.start()
            try:
                wait_response = container.wait(timeout=120)
                exit_code = int(wait_response.get("StatusCode", 1))
            except Exception as exc:
                if not _is_timeout_error(exc):
                    raise
                self._kill_container(container)
                return None, (), "Quarantined Docker npm install timed out after 120s."

            if exit_code != 0:
                raw_err = container.logs(stdout=True, stderr=True)
                msg = _truncate_output(raw_err, 400).replace("\n", " ").strip()
                return None, (), f"Quarantined Docker npm install (--ignore-scripts) failed: {msg}"

            succeeded = True
            return volume_name, plan.packages, None
        except ImageNotFound as exc:
            raise RuntimeError(
                f"Docker Node sandbox image {self._node_image!r} not found. Build it with: "
                "docker build -f apps/api/sandbox/Dockerfile.node "
                f"-t {self._node_image} apps/api/sandbox"
            ) from exc
        finally:
            if container is not None:
                self._remove_container(container)
            if volume is not None and not succeeded:
                try:
                    volume.remove(force=True)
                except DockerException as exc:
                    logger.warning("Failed to remove incomplete cache volume: %s", exc)

    def _run_node(
        self,
        files: Mapping[str, str],
        command: Sequence[str],
        *,
        timeout_seconds: int | None,
        env: Mapping[str, str] | None,
    ) -> ExecutionResult:
        raw_cmd = list(command)
        cmd = (
            validate_node_test_command(["npx", "--no-install", *raw_cmd])
            if raw_cmd[0] in {"vitest", "jest"}
            else validate_node_test_command(raw_cmd)
        )
        # Validate all workspace paths before touching Docker or cache.
        tar_bytes = _build_tar_archive(files, skip_node_modules=True)
        plan = extract_node_dependency_plan(files, command=cmd)
        volume_name, deps_installed, deps_warning = self._ensure_node_modules_volume(plan)

        requested_timeout = (
            self._config.timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        effective_timeout = max(1, min(requested_timeout, self._config.timeout_seconds, 60))
        container_env: dict[str, str] = {
            "HOME": "/tmp",
            "CI": "true",
            "NODE_ENV": "test",
            "NO_COLOR": "1",
            "TMPDIR": "/tmp",
            "XDG_CACHE_HOME": "/tmp/.cache",
            "PATH": (
                f"{self._config.workdir}/node_modules/.bin:"
                f"{_NODE_DEPS_MOUNT}/node_modules/.bin:"
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            ),
        }
        if env:
            container_env.update(env)

        nonce = secrets.token_hex(12)
        fmt_hint = detect_report_format(cmd)
        ext = "json" if fmt_hint == "jest_json" else "xml"
        report_path = f"{self._config.workdir}/.pp-report-{nonce}.{ext}"
        run_cmd, report_format = inject_report_args(cmd, report_path)

        volumes: dict[str, dict[str, str]] | None = None
        exec_cmd = run_cmd
        if volume_name is not None:
            volumes = {
                volume_name: {
                    "bind": _NODE_DEPS_MOUNT,
                    "mode": "ro",
                }
            }
            # Mount cached packages read-only, link entries into a writable node_modules dir
            # so Vitest can create .vite-temp/.vite without mutating any cached package.
            exec_cmd = [
                "sh",
                "-c",
                (
                    "mkdir -p "
                    f"{self._config.workdir}/node_modules/.vite-temp "
                    f"{self._config.workdir}/node_modules/.vite && "
                    f"for e in {_NODE_DEPS_MOUNT}/node_modules/* "
                    f"{_NODE_DEPS_MOUNT}/node_modules/.[!.]*; do "
                    '[ -e "$e" ] || continue; '
                    'b="${e##*/}"; '
                    '[ "$b" = ".vite-temp" ] || [ "$b" = ".vite" ] && continue; '
                    f'ln -s "$e" "{self._config.workdir}/node_modules/$b" 2>/dev/null || true; '
                    'done; exec "$@"'
                ),
                "--",
                *run_cmd,
            ]

        started_at = self._clock()
        container: Any | None = None
        timed_out = False
        exit_code = 1
        stdout_raw: bytes | str = b""
        stderr_raw: bytes | str = b""
        test_report: TestReportSummary | None = None

        try:
            create_kwargs: dict[str, Any] = {
                "image": self._node_image,
                "command": exec_cmd,
                "working_dir": self._config.workdir,
                "user": self._config.user,
                # Use network_mode="none" (not network_disabled=True) so /etc/hosts keeps
                # loopback localhost for Vitest/Jest RPC while blocking all external egress.
                "network_mode": "none",
                # Vitest/esbuild workers need >=512m and >=128 PIDs; keep Python at 256m/64.
                "mem_limit": "512m",
                "memswap_limit": "512m",
                "nano_cpus": max(self._config.nano_cpus, 1_000_000_000),
                "pids_limit": max(self._config.pids_limit, 128),
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
                "tmpfs": {"/tmp": f"rw,nosuid,nodev,size={self._config.tmpfs_size}"},
                "environment": container_env,
                "labels": dict(SANDBOX_LABEL),
            }
            if volumes is not None:
                create_kwargs["volumes"] = volumes

            container = self._client().containers.create(**create_kwargs)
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
            if report_format is not None and not timed_out:
                test_report = _read_container_report(container, report_path, report_format)
        except ImageNotFound as exc:
            raise RuntimeError(
                f"Docker Node sandbox image {self._node_image!r} not found. Build it with: "
                "docker build -f apps/api/sandbox/Dockerfile.node "
                f"-t {self._node_image} apps/api/sandbox"
            ) from exc
        finally:
            if container is not None:
                self._remove_container(container)

        report_missing = bool(
            report_format is not None
            and exit_code == 0
            and not timed_out
            and test_report is None
        )
        duration = max(0.0, self._clock() - started_at)
        stdout_text = _truncate_output(stdout_raw, self._config.max_output_bytes)
        stderr_text = _truncate_output(stderr_raw, self._config.max_output_bytes)
        if exit_code != 0 and deps_warning is None:
            deps_warning = detect_native_addon_failure(f"{stdout_text}\n{stderr_text}")
        return ExecutionResult(
            command=cmd,
            exit_code=exit_code,
            stdout=stdout_text,
            stderr=stderr_text,
            timed_out=timed_out,
            duration_seconds=duration,
            deps_installed=deps_installed,
            deps_skipped=plan.skipped,
            deps_binary_only=False,
            deps_warning=deps_warning,
            language="node",
            network_disabled=True,
            test_report=test_report,
            report_missing=report_missing,
        )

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
        if detect_language(files, cmd) == "node":
            return self._run_node(files, cmd, timeout_seconds=timeout_seconds, env=env)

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

        nonce = secrets.token_hex(12)
        report_path = f"{self._config.workdir}/.pp-report-{nonce}.xml"
        run_cmd, report_format = inject_report_args(cmd, report_path)

        started_at = self._clock()
        container: Any | None = None
        timed_out = False
        exit_code = 1
        stdout_raw: bytes | str = b""
        stderr_raw: bytes | str = b""
        test_report: TestReportSummary | None = None

        try:
            container = self._client().containers.create(
                image=self._config.image,
                command=run_cmd,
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
            if report_format is not None and not timed_out:
                test_report = _read_container_report(container, report_path, report_format)
        finally:
            if container is not None:
                self._remove_container(container)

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
            language="python",
            network_disabled=True,
            test_report=test_report,
            report_missing=report_missing,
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
