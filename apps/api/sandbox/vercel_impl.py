from __future__ import annotations

import contextlib
import logging
import os
import secrets
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

from agent.languages import detect_language
from agent.test_reports import (
    MAX_REPORT_BYTES,
    ReportFormat,
    TestReportSummary,
    detect_report_format,
    inject_report_args,
    parse_test_report,
)
from sandbox.base import (
    ExecutionResult,
    SandboxConfig,
    SandboxProvider,
    normalize_python_command,
)
from sandbox.deps import (
    DependencyPlan,
    build_synthetic_package_json,
    detect_native_addon_failure,
    extract_dependency_plan,
    extract_node_dependency_plan,
)
from sandbox.docker_impl import _is_timeout_error, _truncate_output, validate_relative_path

logger = logging.getLogger(__name__)

DEFAULT_VERCEL_SANDBOX_IMAGE = "vercel/sandbox/python:3.14"
DEFAULT_VERCEL_NODE_IMAGE = "vercel/sandbox/node:22"
_DEFAULT_WORKDIR = "/vercel/sandbox"
_WHEEL_PIP_FLAGS: tuple[str, ...] = (
    "-m",
    "pip",
    "install",
    "--only-binary=:all:",
    "--no-input",
    "--disable-pip-version-check",
    "--timeout",
    "30",
)
_NODE_INSTALL_ARGS: tuple[str, ...] = (
    "install",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    "--legacy-peer-deps",
    "--prefer-offline",
)


def _sanitize_warning(raw: bytes | str, max_chars: int = 240) -> str:
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
    compact = " ".join(text.split())
    if len(compact) <= max_chars:
        return compact
    return compact[: max_chars - 3] + "..."


def _is_vercel_timeout_error(exc: BaseException) -> bool:
    if _is_timeout_error(exc):
        return True
    return type(exc).__name__ == "SandboxTimeoutError" or "timed out" in str(exc).lower()


def _default_client_factory(
    *,
    token: str | None,
    team_id: str | None,
    project_id: str | None,
    oidc_token: str | None,
) -> Any:
    from vercel.sandbox.sync import (
        SandboxCredentials,
        SandboxServiceOptions,
        SyncSandboxClient,
    )

    if token and team_id and project_id:
        options = SandboxServiceOptions(
            credentials_factory=lambda: SandboxCredentials(
                token=token,
                team_id=team_id,
                project_id=project_id,
            )
        )
        return SyncSandboxClient.create(options=options)
    if oidc_token and not os.environ.get("VERCEL_OIDC_TOKEN"):
        os.environ["VERCEL_OIDC_TOKEN"] = oidc_token
    return SyncSandboxClient.create()


def _default_deny_all_policy() -> Any:
    from vercel.sandbox.sync import NetworkPolicy

    return NetworkPolicy.deny_all()


class VercelSandboxProvider(SandboxProvider):
    """Vercel Sandbox microVM runner enforcing deny-all network policy before untrusted upload."""

    def __init__(
        self,
        config: SandboxConfig | None = None,
        *,
        token: str | None = None,
        team_id: str | None = None,
        project_id: str | None = None,
        oidc_token: str | None = None,
        image: str = DEFAULT_VERCEL_SANDBOX_IMAGE,
        node_image: str = DEFAULT_VERCEL_NODE_IMAGE,
        client_factory: Callable[..., Any] | None = None,
        deny_all_factory: Callable[[], Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._config = config or SandboxConfig()
        self._token = (token or "").strip() or None
        self._team_id = (team_id or "").strip() or None
        self._project_id = (project_id or "").strip() or None
        self._oidc_token = (
            (oidc_token or "").strip()
            or os.environ.get("VERCEL_OIDC_TOKEN", "").strip()
            or None
        )
        self._image = image.strip() or DEFAULT_VERCEL_SANDBOX_IMAGE
        self._node_image = node_image.strip() or DEFAULT_VERCEL_NODE_IMAGE
        self._client_factory = client_factory or _default_client_factory
        self._has_injected_factory = client_factory is not None
        self._deny_all_factory = deny_all_factory or _default_deny_all_policy
        self._clock = clock

    def is_available(self) -> bool:
        if self._has_injected_factory:
            return True
        has_token_auth = bool(self._token and self._team_id and self._project_id)
        return has_token_auth or bool(self._oidc_token)

    def _upload_files(
        self,
        sandbox: Any,
        workdir: str,
        validated_files: list[tuple[PurePosixPath, str]],
    ) -> None:
        created_dirs: set[str] = set()
        for rel_path, content in validated_files:
            target = PurePosixPath(workdir) / rel_path
            parent_str = target.parent.as_posix()
            if parent_str != workdir and parent_str not in created_dirs:
                sandbox.fs.mkdir(parent_str, recursive=True)
                created_dirs.add(parent_str)
            sandbox.fs.write_text(target.as_posix(), content)

    def _install_phase_one(
        self,
        sandbox: Any,
        workdir: str,
        plan: DependencyPlan,
    ) -> tuple[tuple[str, ...], bool, str | None]:
        """Install pytest + quarantined binary wheels on a clean empty microVM."""
        if plan.packages:
            batch_args = [*_WHEEL_PIP_FLAGS, "pytest", *plan.packages]
            try:
                install = sandbox.run_command(
                    "python3",
                    batch_args,
                    cwd=workdir,
                    kill_after=90,
                    capture_output=True,
                )
                if int(getattr(install, "returncode", 1)) == 0:
                    return plan.packages, True, None
                raw_err = getattr(install, "stderr", b"") or getattr(install, "stdout", b"") or b""
                warning = (
                    "Quarantined wheel batch install failed; fell back to pytest-only "
                    f"(--only-binary=:all:): {_sanitize_warning(raw_err)}"
                )
            except Exception as exc:
                warning = (
                    "Quarantined wheel batch install failed; fell back to pytest-only "
                    f"(--only-binary=:all:): {_sanitize_warning(str(exc))}"
                )

            fallback = sandbox.run_command(
                "python3",
                [*_WHEEL_PIP_FLAGS, "pytest"],
                cwd=workdir,
                kill_after=45,
                capture_output=True,
            )
            if int(getattr(fallback, "returncode", 1)) != 0:
                install_err = getattr(fallback, "stderr", b"") or b""
                raise RuntimeError(
                    "Failed to install pytest in Vercel Sandbox: "
                    f"{_truncate_output(install_err, 512)}"
                )
            return (), True, warning

        probe = sandbox.run_command(
            "python3",
            ["-m", "pytest", "--version"],
            cwd=workdir,
            kill_after=15,
            capture_output=True,
        )
        if int(getattr(probe, "returncode", 1)) != 0:
            install = sandbox.run_command(
                "python3",
                [*_WHEEL_PIP_FLAGS, "pytest"],
                cwd=workdir,
                kill_after=45,
                capture_output=True,
            )
            if int(getattr(install, "returncode", 1)) != 0:
                install_err = getattr(install, "stderr", b"") or b""
                raise RuntimeError(
                    "Failed to install pytest in Vercel Sandbox: "
                    f"{_truncate_output(install_err, 512)}"
                )
        return (), True, None

    def _install_node_phase_one(
        self,
        sandbox: Any,
        workdir: str,
        plan: DependencyPlan,
    ) -> tuple[tuple[str, ...], bool, str | None]:
        """Install quarantined npm packages with --ignore-scripts from a script-free manifest."""
        synthetic_pkg = build_synthetic_package_json(plan)
        sandbox.fs.write_text((PurePosixPath(workdir) / "package.json").as_posix(), synthetic_pkg)
        try:
            install = sandbox.run_command(
                "npm",
                list(_NODE_INSTALL_ARGS),
                cwd=workdir,
                kill_after=120,
                capture_output=True,
            )
            if int(getattr(install, "returncode", 1)) == 0:
                return plan.packages, False, None
            raw_err = getattr(install, "stderr", b"") or getattr(install, "stdout", b"") or b""
            warning = (
                "Quarantined npm install (--ignore-scripts) failed: "
                f"{_sanitize_warning(raw_err)}"
            )
            return (), False, warning
        except Exception as exc:
            return (
                (),
                False,
                f"Quarantined npm install (--ignore-scripts) failed: {_sanitize_warning(str(exc))}",
            )

    def run(
        self,
        files: Mapping[str, str],
        command: Sequence[str],
        *,
        timeout_seconds: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        raw_cmd = list(command)
        if not raw_cmd:
            raise ValueError("Sandbox command must not be empty")
        language = detect_language(files, raw_cmd)
        cmd = normalize_python_command(raw_cmd) if language == "python" else raw_cmd
        # Validate all paths and parse dependencies statically on the host BEFORE booting a microVM.
        validated_files = [
            (validate_relative_path(raw_path), content)
            for raw_path, content in sorted(files.items())
        ]
        if language == "node":
            plan = extract_node_dependency_plan(files, command=cmd)
            upload_files = [
                (rel_path, content)
                for rel_path, content in validated_files
                if "node_modules" not in rel_path.parts
            ]
            selected_image = self._node_image
        else:
            plan = extract_dependency_plan(files)
            upload_files = validated_files
            selected_image = self._image

        if not self.is_available():
            raise RuntimeError(
                "Vercel Sandbox credentials missing. Set VERCEL_TOKEN + VERCEL_TEAM_ID + "
                "VERCEL_PROJECT_ID (or VERCEL_OIDC_TOKEN locally)."
            )

        requested_timeout = (
            self._config.timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        effective_timeout = max(1, min(requested_timeout, self._config.timeout_seconds, 60))
        is_pytest_cmd = (
            language == "python"
            and len(cmd) >= 3
            and cmd[0] == "python3"
            and cmd[1] == "-m"
            and cmd[2] == "pytest"
        )
        if language == "node":
            time_limit_margin = 135
        else:
            time_limit_margin = 105 if (is_pytest_cmd and plan.packages) else 45
        started_at = self._clock()
        timed_out = False
        exit_code = 1
        stdout_raw: bytes | str = b""
        stderr_raw: bytes | str = b""
        deps_installed: tuple[str, ...] = ()
        deps_binary_only: bool | None = None
        deps_warning: str | None = None
        test_report: TestReportSummary | None = None
        report_format: ReportFormat | None = None

        client = self._client_factory(
            token=self._token,
            team_id=self._team_id,
            project_id=self._project_id,
            oidc_token=self._oidc_token,
        )
        try:
            with client.create_sandbox(
                image=selected_image,
                persistent=False,
                execution_time_limit=effective_timeout + time_limit_margin,
                destroy=True,
            ) as sandbox:
                workdir = str(getattr(sandbox, "cwd", None) or _DEFAULT_WORKDIR)
                # Phase 1: Install quarantined deps on the clean empty sandbox.
                if language == "node":
                    deps_installed, deps_binary_only, deps_warning = self._install_node_phase_one(
                        sandbox, workdir, plan
                    )
                elif is_pytest_cmd:
                    deps_installed, deps_binary_only, deps_warning = self._install_phase_one(
                        sandbox, workdir, plan
                    )

                # Phase 2: Lock network BEFORE uploading a single byte of untrusted code.
                deny_policy = self._deny_all_factory()
                if hasattr(sandbox, "update_network_policy"):
                    sandbox.update_network_policy(deny_policy)
                else:
                    sandbox.update(network_policy=deny_policy)

                self._upload_files(sandbox, workdir, upload_files)

                if language == "node":
                    sandbox_env: dict[str, str] = {
                        "CI": "true",
                        "NODE_ENV": "test",
                        "NO_COLOR": "1",
                    }
                else:
                    has_src_layout = any(
                        rel_path.parts and rel_path.parts[0] == "src"
                        for rel_path, _ in upload_files
                    )
                    pythonpath = f"{workdir}:{workdir}/src" if has_src_layout else workdir
                    sandbox_env = {
                        "PYTHONDONTWRITEBYTECODE": "1",
                        "PYTHONUNBUFFERED": "1",
                        "PYTHONPATH": pythonpath,
                    }
                if env:
                    sandbox_env.update(env)

                nonce = secrets.token_hex(12)
                fmt_hint = detect_report_format(cmd)
                ext = "json" if fmt_hint == "jest_json" else "xml"
                report_path = f"{workdir}/.pp-report-{nonce}.{ext}"
                run_cmd, report_format = inject_report_args(cmd, report_path)

                try:
                    completed = sandbox.run_command(
                        run_cmd[0],
                        run_cmd[1:],
                        cwd=workdir,
                        env=sandbox_env,
                        kill_after=effective_timeout,
                        capture_output=True,
                    )
                    exit_code = int(getattr(completed, "returncode", 1))
                    stdout_raw = getattr(completed, "stdout", b"") or b""
                    stderr_raw = getattr(completed, "stderr", b"") or b""
                except Exception as exc:
                    if _is_vercel_timeout_error(exc):
                        timed_out = True
                        exit_code = 124
                        stderr_raw = f"Command timed out after {effective_timeout}s"
                    else:
                        raise
                finally:
                    if report_format is not None and not timed_out and hasattr(
                        sandbox.fs, "read_text"
                    ):
                        try:
                            raw_report = sandbox.fs.read_text(report_path)
                            if (
                                isinstance(raw_report, str)
                                and len(raw_report.encode("utf-8", errors="replace"))
                                <= MAX_REPORT_BYTES
                            ):
                                test_report = parse_test_report(raw_report, report_format)
                        except Exception:
                            test_report = None
                        if hasattr(sandbox.fs, "remove"):
                            with contextlib.suppress(Exception):
                                sandbox.fs.remove(report_path)
        finally:
            close_fn = getattr(client, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception as exc:
                    logger.warning("Vercel Sandbox client close failed: %s", exc)

        report_missing = bool(
            report_format is not None
            and exit_code == 0
            and not timed_out
            and test_report is None
        )
        duration = max(0.0, self._clock() - started_at)
        stdout_text = _truncate_output(stdout_raw, self._config.max_output_bytes)
        stderr_text = _truncate_output(stderr_raw, self._config.max_output_bytes)
        if language == "node" and exit_code != 0 and deps_warning is None:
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
            deps_binary_only=deps_binary_only,
            deps_warning=deps_warning,
            language=language,
            network_disabled=True,
            fs_isolated=True,
            isolation_mode="vercel_microvm",
            test_report=test_report,
            report_missing=report_missing,
        )
