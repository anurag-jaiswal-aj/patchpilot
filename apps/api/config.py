from __future__ import annotations

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ENV_FILE = REPO_ROOT / ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=DEFAULT_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    gemini_api_key: SecretStr | None = None
    groq_api_key: SecretStr | None = None
    gemini_triage_model: str = "gemini-3.5-flash-lite"
    gemini_patch_model: str = "gemini-3.8-flash"
    groq_fallback_model: str = "openai/gpt-oss-120b"
    groq_base_url: str = "https://api.groq.com/openai/v1"

    gemini_rpm: float = Field(default=10.0, gt=0)
    groq_rpm: float = Field(default=10.0, gt=0)
    llm_max_backoff_retries: int = Field(default=3, ge=0, le=6)
    llm_base_backoff_seconds: float = Field(default=1.0, gt=0)
    llm_max_backoff_seconds: float = Field(default=16.0, gt=0)
    llm_per_call_timeout_seconds: float = Field(default=30.0, gt=0)

    agent_max_steps: int = Field(default=10, ge=1)
    agent_max_patch_retries: int = Field(default=3, ge=1)
    agent_max_wall_clock_seconds: float = Field(default=120.0, gt=0)

    sandbox_image: str = "patchpilot-sandbox:py313"
    sandbox_mem_limit: str = "256m"
    sandbox_nano_cpus: int = Field(default=500_000_000, gt=0)
    sandbox_pids_limit: int = Field(default=64, gt=0)
    sandbox_timeout_seconds: int = Field(default=60, ge=1, le=60)
