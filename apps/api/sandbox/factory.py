from __future__ import annotations

from config import Settings
from sandbox.base import SandboxConfig, SandboxProvider
from sandbox.docker_impl import DockerSandboxProvider
from sandbox.e2b_impl import E2BSandboxProvider


def build_sandbox_provider(settings: Settings) -> SandboxProvider:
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
    return DockerSandboxProvider(config)
