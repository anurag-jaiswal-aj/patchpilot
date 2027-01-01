from __future__ import annotations

from collections.abc import Mapping

from config import Settings
from sandbox.base import SandboxConfig, SandboxProvider
from sandbox.ci_runner_impl import CIRunnerSandboxProvider
from sandbox.docker_impl import DockerSandboxProvider
from sandbox.e2b_impl import E2BSandboxProvider
from sandbox.vercel_impl import VercelSandboxProvider


def build_sandbox_provider(
    settings: Settings,
    *,
    allow_host_exec: bool = False,
    require_network_isolation: bool = False,
    python_bin: str | None = None,
    base_env: Mapping[str, str] | None = None,
) -> SandboxProvider:
    config = SandboxConfig(
        image=settings.sandbox_image,
        mem_limit=settings.sandbox_mem_limit,
        nano_cpus=settings.sandbox_nano_cpus,
        pids_limit=settings.sandbox_pids_limit,
        timeout_seconds=settings.sandbox_timeout_seconds,
    )
    if settings.sandbox_provider == "e2b":
        api_key = settings.e2b_api_key.get_secret_value() if settings.e2b_api_key else None
        return E2BSandboxProvider(
            config,
            api_key=api_key,
            template=settings.e2b_template or None,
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
        )
    return DockerSandboxProvider(config, node_image=settings.docker_node_sandbox_image)
