from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

AllowedEmbeddingDim = Literal[768, 1536, 3072]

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
    llm_model_cooldown_seconds: float = Field(default=60.0, ge=0)

    agent_max_steps: int = Field(default=13, ge=1)
    agent_max_patch_retries: int = Field(default=3, ge=1)
    agent_max_wall_clock_seconds: float = Field(default=120.0, gt=0)

    sandbox_provider: Literal["docker", "e2b", "vercel", "ci_runner"] = "docker"
    sandbox_image: str = "patchpilot-sandbox:py313"
    docker_node_sandbox_image: str = "patchpilot-sandbox:node22"
    sandbox_mem_limit: str = "256m"
    sandbox_nano_cpus: int = Field(default=500_000_000, gt=0)
    sandbox_pids_limit: int = Field(default=64, gt=0)
    sandbox_timeout_seconds: int = Field(default=60, ge=1, le=60)
    e2b_api_key: SecretStr | None = None
    e2b_template: str | None = None
    vercel_token: SecretStr | None = None
    vercel_team_id: str | None = None
    vercel_project_id: str | None = None
    vercel_oidc_token: SecretStr | None = None
    vercel_sandbox_image: str = "vercel/sandbox/python:3.14"
    vercel_node_sandbox_image: str = "vercel/sandbox/node:22"

    langfuse_public_key: SecretStr | None = None
    langfuse_secret_key: SecretStr | None = None
    langfuse_base_url: str = "https://cloud.langfuse.com"

    embedding_model: str = "gemini-embedding-001"
    embedding_dimensions: AllowedEmbeddingDim = 768
    embedding_batch_size: int = Field(default=32, ge=1, le=100)
    embedding_rpm: float = Field(default=20.0, gt=0)

    @field_validator("embedding_dimensions", mode="before")
    @classmethod
    def _coerce_embedding_dimensions(cls, value: object) -> object:
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip())
        return value

    retrieval_mode: Literal["auto", "local", "pgvector"] = "auto"
    retrieval_pgvector_min_files: int = Field(default=250, ge=1)
    retrieval_top_k_chunks: int = Field(default=12, ge=1, le=100)
    retrieval_top_k_files: int = Field(default=5, ge=1, le=20)
    retrieval_rrf_k: int = Field(default=60, ge=1)
    retrieval_max_total_chars: int = Field(default=24_000, ge=500)

    database_url: SecretStr | None = None
    database_url_unpooled: SecretStr | None = None

    app_env: Literal["development", "test", "production"] = "development"
    patchpilot_api_token: SecretStr | None = None
    patchpilot_signing_private_key: SecretStr | None = None
    allow_public_byok_runs: bool = False
    public_byok_rate_limit_per_hour: int = Field(default=3, ge=1)
    trust_proxy_headers: bool = False
    github_token: SecretStr | None = None
    github_base_branch: str = "main"
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"]
    )
