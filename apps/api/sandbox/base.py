from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from agent.schemas import IsolationMode as IsolationMode
from agent.test_reports import TestReportSummary


class SandboxPathError(ValueError):
    """Raised when a file path supplied to a sandbox is unsafe."""


class SandboxConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    image: str = "patchpilot-sandbox:py313"
    mem_limit: str = "256m"
    nano_cpus: int = Field(default=500_000_000, gt=0)
    pids_limit: int = Field(default=64, gt=0)
    timeout_seconds: int = Field(default=60, ge=1, le=60)
    workdir: str = "/workspace"
    user: str = "1000:1000"
    tmpfs_size: str = "32m"
    max_output_bytes: int = Field(default=65_536, ge=1024)


class ExecutionResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float
    deps_installed: tuple[str, ...] = ()
    deps_skipped: tuple[str, ...] = ()
    deps_binary_only: bool | None = None
    deps_warning: str | None = None
    language: Literal["python", "node"] | None = None
    network_disabled: bool | None = None
    fs_isolated: bool | None = None
    isolation_mode: IsolationMode | None = None
    test_report: TestReportSummary | None = None
    report_missing: bool = False


def normalize_python_command(command: Sequence[str]) -> list[str]:
    cmd = list(command)
    if not cmd:
        raise ValueError("Sandbox command must not be empty")
    if cmd[0] == "pytest":
        return ["python3", "-m", "pytest", *cmd[1:]]
    return cmd


class SandboxProvider(ABC):
    @abstractmethod
    def is_available(self) -> bool:
        """Return True if the sandbox backend is reachable."""

    @abstractmethod
    def run(
        self,
        files: Mapping[str, str],
        command: Sequence[str],
        *,
        timeout_seconds: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        """Execute a command over an isolated copy of `files`."""
