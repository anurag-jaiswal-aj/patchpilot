from __future__ import annotations

import logging
import os
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

from sandbox.base import ExecutionResult, SandboxConfig, SandboxProvider
from sandbox.docker_impl import _is_timeout_error, _truncate_output, validate_relative_path
from sandbox.e2b_impl import normalize_e2b_command

logger = logging.getLogger(__name__)

DEFAULT_VERCEL_SANDBOX_IMAGE = "vercel/sandbox/python:3.14"
_DEFAULT_WORKDIR = "/vercel/sandbox"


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

    def run(
        self,
        files: Mapping[str, str],
        command: Sequence[str],
        *,
        timeout_seconds: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        cmd = normalize_e2b_command(command)
        # Validate all paths BEFORE provisioning a remote microVM.
        validated_files = [
            (validate_relative_path(raw_path), content)
            for raw_path, content in sorted(files.items())
        ]
        if not self.is_available():
            raise RuntimeError(
                "Vercel Sandbox credentials missing. Set VERCEL_TOKEN + VERCEL_TEAM_ID + "
                "VERCEL_PROJECT_ID (or VERCEL_OIDC_TOKEN locally)."
            )

        requested_timeout = (
            self._config.timeout_seconds if timeout_seconds is None else timeout_seconds
        )
        effective_timeout = max(1, min(requested_timeout, self._config.timeout_seconds, 60))
        started_at = self._clock()
        timed_out = False
        exit_code = 1
        stdout_raw: bytes | str = b""
        stderr_raw: bytes | str = b""

        client = self._client_factory(
            token=self._token,
            team_id=self._team_id,
            project_id=self._project_id,
            oidc_token=self._oidc_token,
        )
        try:
            with client.create_sandbox(
                image=self._image,
                persistent=False,
                execution_time_limit=effective_timeout + 45,
                destroy=True,
            ) as sandbox:
                workdir = str(getattr(sandbox, "cwd", None) or _DEFAULT_WORKDIR)
                # Install pytest on the clean empty sandbox BEFORE locking down the network.
                if len(cmd) >= 3 and cmd[0] == "python3" and cmd[1] == "-m" and cmd[2] == "pytest":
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
                            [
                                "-m",
                                "pip",
                                "install",
                                "--quiet",
                                "--disable-pip-version-check",
                                "pytest",
                            ],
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

                # Strict zero-network invariant: lock network BEFORE uploading untrusted code.
                deny_policy = self._deny_all_factory()
                if hasattr(sandbox, "update_network_policy"):
                    sandbox.update_network_policy(deny_policy)
                else:
                    sandbox.update(network_policy=deny_policy)

                self._upload_files(sandbox, workdir, validated_files)

                sandbox_env: dict[str, str] = {
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONUNBUFFERED": "1",
                    "PYTHONPATH": workdir,
                }
                if env:
                    sandbox_env.update(env)

                try:
                    completed = sandbox.run_command(
                        cmd[0],
                        cmd[1:],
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
            close_fn = getattr(client, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception as exc:
                    logger.warning("Vercel Sandbox client close failed: %s", exc)

        duration = max(0.0, self._clock() - started_at)
        return ExecutionResult(
            command=cmd,
            exit_code=exit_code,
            stdout=_truncate_output(stdout_raw, self._config.max_output_bytes),
            stderr=_truncate_output(stderr_raw, self._config.max_output_bytes),
            timed_out=timed_out,
            duration_seconds=duration,
        )
