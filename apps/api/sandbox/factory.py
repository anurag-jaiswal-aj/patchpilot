from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from config import Settings
from sandbox.base import SandboxConfig, SandboxProvider
from sandbox.ci_runner_impl import CIRunnerSandboxProvider
from sandbox.docker_impl import DockerSandboxProvider
from sandbox.vercel_impl import VercelSandboxProvider


def build_sandbox_provider(
    settings: Settings,
    *,
    allow_host_exec: bool = False,
    require_network_isolation: bool = False,
    python_bin: str | None = None,
    base_env: Mapping[str, str] | None = None,
    auto_build_docker: bool = False,
    working_dir: Path | None = None,
    repo_root: Path | None = None,
) -> SandboxProvider:
    config = SandboxConfig(
        image=settings.sandbox_image,
        mem_limit=settings.sandbox_mem_limit,
        nano_cpus=settings.sandbox_nano_cpus,
        pids_limit=settings.sandbox_pids_limit,
        timeout_seconds=settings.sandbox_timeout_seconds,
    )
    if settings.sandbox_provider == "vercel":
        return VercelSandboxProvider(
            config,
            token=settings.vercel_token.get_secret_value() if settings.vercel_token else None,
            team_id=settings.vercel_team_id,
            project_id=settings.vercel_project_id,
            oidc_token=(
                settings.vercel_oidc_token.get_secret_value()
                if settings.vercel_oidc_token
                else None
            ),
            image=settings.vercel_sandbox_image,
            node_image=settings.vercel_node_sandbox_image,
        )
    if settings.sandbox_provider == "ci_runner":
        return CIRunnerSandboxProvider(
            config,
            allow_host_exec=allow_host_exec,
            require_network_isolation=require_network_isolation,
            python_bin=python_bin,
            base_env=base_env,
            working_dir=working_dir,
            repo_root=repo_root,
        )
    return DockerSandboxProvider(
        config,
        node_image=settings.docker_node_sandbox_image,
        auto_build_images=auto_build_docker,
    )
