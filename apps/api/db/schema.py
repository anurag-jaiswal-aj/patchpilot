from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agent.schemas import RiskLevel, RunStatus

_UNSET: Any = object()

RUN_SELECT_COLUMNS = """
    id, status, fixture_id, repo_url, risk_level, risk_reasons,
    final_diff, pr_url, reviewer_note, abort_reason, usage_json,
    patched_files, proof_bundle_json, created_at, updated_at
"""

SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS runs (
        id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        fixture_id TEXT NOT NULL,
        repo_url TEXT,
        risk_level TEXT,
        risk_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
        final_diff TEXT NOT NULL DEFAULT '',
        pr_url TEXT,
        reviewer_note TEXT,
        abort_reason TEXT,
        usage_json JSONB NOT NULL DEFAULT '[]'::jsonb,
        patched_files JSONB NOT NULL DEFAULT '{}'::jsonb,
        proof_bundle_json JSONB,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    "ALTER TABLE runs ADD COLUMN IF NOT EXISTS proof_bundle_json JSONB",
    "CREATE INDEX IF NOT EXISTS runs_created_at_idx ON runs (created_at DESC)",
    """
    CREATE TABLE IF NOT EXISTS run_events (
        run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
        seq INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (run_id, seq)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS api_rate_limits (
        bucket_key TEXT NOT NULL,
        window_start TIMESTAMPTZ NOT NULL,
        request_count INT NOT NULL,
        PRIMARY KEY (bucket_key, window_start)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS failure_fingerprints (
        fingerprint TEXT PRIMARY KEY,
        repo_key TEXT NOT NULL,
        test_command TEXT NOT NULL,
        first_run_id TEXT NOT NULL,
        last_run_id TEXT NOT NULL,
        hit_count INT NOT NULL DEFAULT 1,
        expires_at TIMESTAMPTZ NOT NULL,
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS pr_circuit_breaker_events (
        id BIGSERIAL PRIMARY KEY,
        repo_key TEXT NOT NULL,
        run_id TEXT NOT NULL,
        pr_url TEXT,
        created_at TIMESTAMPTZ NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS pr_cb_repo_created_idx
    ON pr_circuit_breaker_events (repo_key, created_at DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS pr_outcomes (
        run_id TEXT PRIMARY KEY,
        repo TEXT NOT NULL,
        pr_number INT NOT NULL,
        pr_url TEXT NOT NULL,
        pr_state TEXT NOT NULL,
        is_draft BOOLEAN NOT NULL DEFAULT TRUE,
        merged BOOLEAN NOT NULL DEFAULT FALSE,
        human_edited BOOLEAN NOT NULL DEFAULT FALSE,
        bot_commit_sha TEXT,
        head_commit_sha TEXT,
        synced_at TIMESTAMPTZ NOT NULL,
        created_at TIMESTAMPTZ NOT NULL
    )
    """,
)


class RunSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    status: RunStatus
    fixture_id: str
    repo_url: str | None = None
    risk_level: RiskLevel | None = None
    risk_reasons: list[str] = Field(default_factory=list)
    final_diff: str = ""
    pr_url: str | None = None
    reviewer_note: str | None = None
    abort_reason: str | None = None
    usage_json: list[dict[str, Any]] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime


class RunRecord(RunSummary):
    patched_files: dict[str, str] = Field(default_factory=dict)
    proof_bundle_json: dict[str, Any] | None = None


class RunEventRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    run_id: str
    seq: int = Field(ge=1)
    event_type: str
    payload_json: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class FingerprintCheckResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    deduplicated: bool
    prior_run_id: str | None = None
    hit_count: int = Field(ge=1)
    expires_at: datetime


class PROutcomeRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    run_id: str
    repo: str
    pr_number: int = Field(ge=1)
    pr_url: str
    pr_state: str
    is_draft: bool = True
    merged: bool = False
    human_edited: bool = False
    bot_commit_sha: str | None = None
    head_commit_sha: str | None = None
    synced_at: datetime
    created_at: datetime


class OutcomeMetrics(BaseModel):
    model_config = ConfigDict(frozen=True)

    total_runs: int = 0
    verified_runs: int = 0
    deduplicated_runs: int = 0
    by_language: dict[str, int] = Field(default_factory=dict)
    avg_estimated_cost_usd: float = 0.0
    tracked_prs: int = 0
    merged_prs: int = 0
    closed_prs: int = 0
    open_prs: int = 0
    human_edited_prs: int = 0
    merge_acceptance_rate: float | None = None
    signing_key_id: str | None = None


class RunRepository(ABC):
    @abstractmethod
    def ensure_schema(self) -> None: ...

    @abstractmethod
    def create_run(
        self,
        run_id: str,
        *,
        fixture_id: str,
        status: RunStatus = RunStatus.QUEUED,
        repo_url: str | None = None,
    ) -> RunRecord: ...

    @abstractmethod
    def get_run(self, run_id: str) -> RunRecord | None: ...

    @abstractmethod
    def list_runs(self, *, limit: int = 50) -> list[RunSummary]: ...

    @abstractmethod
    def update_run(
        self,
        run_id: str,
        *,
        status: RunStatus | Any = _UNSET,
        risk_level: RiskLevel | None | Any = _UNSET,
        risk_reasons: list[str] | Any = _UNSET,
        final_diff: str | Any = _UNSET,
        patched_files: dict[str, str] | Any = _UNSET,
        proof_bundle_json: dict[str, Any] | None | Any = _UNSET,
        pr_url: str | None | Any = _UNSET,
        reviewer_note: str | None | Any = _UNSET,
        abort_reason: str | None | Any = _UNSET,
        usage_json: list[dict[str, Any]] | Any = _UNSET,
    ) -> RunRecord | None: ...

    @abstractmethod
    def transition_status(
        self,
        run_id: str,
        *,
        expected_statuses: Sequence[RunStatus],
        new_status: RunStatus,
        pr_url: str | None | Any = _UNSET,
        reviewer_note: str | None | Any = _UNSET,
        abort_reason: str | None | Any = _UNSET,
    ) -> RunRecord | None:
        """Atomically transition status only if current status is in `expected_statuses`."""

    @abstractmethod
    def append_event(
        self,
        run_id: str,
        event_type: str,
        payload_json: dict[str, Any],
    ) -> RunEventRecord: ...

    @abstractmethod
    def list_events(self, run_id: str, *, after_seq: int = 0) -> list[RunEventRecord]: ...

    @abstractmethod
    def delete_run(self, run_id: str) -> bool: ...

    @abstractmethod
    def recover_stale_runs(self, *, reason: str) -> int: ...

    @abstractmethod
    def check_rate_limit(
        self,
        bucket_key: str,
        *,
        max_requests: int,
        window_seconds: int = 3600,
        now: datetime | None = None,
    ) -> bool: ...

    @abstractmethod
    def check_and_record_fingerprint(
        self,
        fingerprint: str,
        *,
        repo_key: str,
        test_command: str,
        run_id: str,
        window_minutes: int,
        force: bool = False,
        now: datetime | None = None,
    ) -> FingerprintCheckResult: ...

    @abstractmethod
    def count_recent_prs(
        self,
        repo_key: str,
        *,
        hours: int = 24,
        now: datetime | None = None,
    ) -> int: ...

    @abstractmethod
    def record_pr_opened(
        self,
        repo_key: str,
        *,
        run_id: str,
        pr_url: str | None = None,
        now: datetime | None = None,
    ) -> None: ...

    @abstractmethod
    def upsert_pr_outcome(
        self,
        *,
        run_id: str,
        repo: str,
        pr_number: int,
        pr_url: str,
        pr_state: str = "OPEN",
        is_draft: bool = True,
        merged: bool = False,
        human_edited: bool = False,
        bot_commit_sha: str | None = None,
        head_commit_sha: str | None = None,
        now: datetime | None = None,
    ) -> PROutcomeRecord: ...

    @abstractmethod
    def get_pr_outcome(self, run_id: str) -> PROutcomeRecord | None: ...

    @abstractmethod
    def list_pr_outcomes(self, limit: int = 10) -> list[PROutcomeRecord]: ...

    @abstractmethod
    def get_outcome_metrics(self) -> OutcomeMetrics: ...


class RepositoryRateLimiter:
    """Rate limiter backed by RunRepository (Postgres in prod, in-memory in tests)."""

    def __init__(
        self,
        repository: RunRepository,
        *,
        max_requests: int,
        window_seconds: float = 3600.0,
    ) -> None:
        if max_requests < 1 or window_seconds <= 0:
            raise ValueError("max_requests must be >= 1 and window_seconds must be > 0")
        self._repository = repository
        self._max_requests = max_requests
        self._window_seconds = max(1, int(window_seconds))

    def allow(self, key: str) -> bool:
        return self._repository.check_rate_limit(
            key,
            max_requests=self._max_requests,
            window_seconds=self._window_seconds,
        )


def window_start(current: datetime, window_seconds: int) -> datetime:
    epoch = int(current.timestamp())
    floored = (epoch // window_seconds) * window_seconds
    return datetime.fromtimestamp(floored, tz=UTC)


def utc_now() -> datetime:
    return datetime.now(UTC)


def to_summary(record: RunRecord) -> RunSummary:
    return RunSummary(
        id=record.id,
        status=record.status,
        fixture_id=record.fixture_id,
        repo_url=record.repo_url,
        risk_level=record.risk_level,
        risk_reasons=list(record.risk_reasons),
        final_diff=record.final_diff,
        pr_url=record.pr_url,
        reviewer_note=record.reviewer_note,
        abort_reason=record.abort_reason,
        usage_json=list(record.usage_json),
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


def row_to_run(row: tuple[Any, ...]) -> RunRecord:
    return RunRecord(
        id=str(row[0]),
        status=RunStatus(str(row[1])),
        fixture_id=str(row[2]),
        repo_url=str(row[3]) if row[3] is not None else None,
        risk_level=RiskLevel(str(row[4])) if row[4] is not None else None,
        risk_reasons=list(row[5] or []),
        final_diff=str(row[6] or ""),
        pr_url=str(row[7]) if row[7] is not None else None,
        reviewer_note=str(row[8]) if row[8] is not None else None,
        abort_reason=str(row[9]) if row[9] is not None else None,
        usage_json=list(row[10] or []),
        patched_files=dict(row[11] or {}),
        proof_bundle_json=dict(row[12]) if isinstance(row[12], dict) else None,
        created_at=row[13],
        updated_at=row[14],
    )


def row_to_event(row: tuple[Any, ...]) -> RunEventRecord:
    return RunEventRecord(
        run_id=str(row[0]),
        seq=int(row[1]),
        event_type=str(row[2]),
        payload_json=dict(row[3] or {}),
        created_at=row[4],
    )


def row_to_pr_outcome(row: tuple[Any, ...]) -> PROutcomeRecord:
    return PROutcomeRecord(
        run_id=str(row[0]),
        repo=str(row[1]),
        pr_number=int(row[2]),
        pr_url=str(row[3]),
        pr_state=str(row[4]),
        is_draft=bool(row[5]),
        merged=bool(row[6]),
        human_edited=bool(row[7]),
        bot_commit_sha=str(row[8]) if row[8] is not None else None,
        head_commit_sha=str(row[9]) if row[9] is not None else None,
        synced_at=row[10],
        created_at=row[11],
    )
