from __future__ import annotations

import json
import threading
from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from pydantic import BaseModel, ConfigDict, Field

from agent.schemas import RiskLevel, RunStatus

_UNSET: Any = object()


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


def _window_start(current: datetime, window_seconds: int) -> datetime:
    epoch = int(current.timestamp())
    floored = (epoch // window_seconds) * window_seconds
    return datetime.fromtimestamp(floored, tz=UTC)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _to_summary(record: RunRecord) -> RunSummary:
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


class InMemoryRunRepository(RunRepository):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: dict[str, RunRecord] = {}
        self._events: dict[str, list[RunEventRecord]] = {}
        self._rate_limits: dict[tuple[str, datetime], int] = {}
        self._fingerprints: dict[str, tuple[str, str, str, str, int, datetime, datetime]] = {}
        self._pr_events: list[tuple[str, str, str | None, datetime]] = []
        self._pr_outcomes: dict[str, PROutcomeRecord] = {}

    def ensure_schema(self) -> None:
        return None

    def create_run(
        self,
        run_id: str,
        *,
        fixture_id: str,
        status: RunStatus = RunStatus.QUEUED,
        repo_url: str | None = None,
    ) -> RunRecord:
        now = _utc_now()
        record = RunRecord(
            id=run_id,
            status=status,
            fixture_id=fixture_id,
            repo_url=repo_url,
            created_at=now,
            updated_at=now,
        )
        with self._lock:
            self._runs[run_id] = record
            self._events.setdefault(run_id, [])
        return record

    def get_run(self, run_id: str) -> RunRecord | None:
        with self._lock:
            return self._runs.get(run_id)

    def list_runs(self, *, limit: int = 50) -> list[RunSummary]:
        with self._lock:
            ordered = sorted(
                self._runs.values(),
                key=lambda item: (item.created_at, item.id),
                reverse=True,
            )
            return [_to_summary(r) for r in ordered[:limit]]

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
    ) -> RunRecord | None:
        with self._lock:
            current = self._runs.get(run_id)
            if current is None:
                return None
            updates: dict[str, Any] = {"updated_at": _utc_now()}
            for field, val in (
                ("status", status),
                ("risk_level", risk_level),
                ("risk_reasons", risk_reasons),
                ("final_diff", final_diff),
                ("patched_files", patched_files),
                ("proof_bundle_json", proof_bundle_json),
                ("pr_url", pr_url),
                ("reviewer_note", reviewer_note),
                ("abort_reason", abort_reason),
                ("usage_json", usage_json),
            ):
                if val is not _UNSET:
                    updates[field] = val
            updated = current.model_copy(update=updates)
            self._runs[run_id] = updated
            return updated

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
        allowed = set(expected_statuses)
        with self._lock:
            current = self._runs.get(run_id)
            if current is None or current.status not in allowed:
                return None
            updates: dict[str, Any] = {"status": new_status, "updated_at": _utc_now()}
            if pr_url is not _UNSET:
                updates["pr_url"] = pr_url
            if reviewer_note is not _UNSET:
                updates["reviewer_note"] = reviewer_note
            if abort_reason is not _UNSET:
                updates["abort_reason"] = abort_reason
            updated = current.model_copy(update=updates)
            self._runs[run_id] = updated
            return updated

    def append_event(
        self,
        run_id: str,
        event_type: str,
        payload_json: dict[str, Any],
    ) -> RunEventRecord:
        with self._lock:
            events = self._events.setdefault(run_id, [])
            event = RunEventRecord(
                run_id=run_id,
                seq=len(events) + 1,
                event_type=event_type,
                payload_json=dict(payload_json),
                created_at=_utc_now(),
            )
            events.append(event)
            return event

    def list_events(self, run_id: str, *, after_seq: int = 0) -> list[RunEventRecord]:
        with self._lock:
            return [e for e in self._events.get(run_id, []) if e.seq > after_seq]

    def delete_run(self, run_id: str) -> bool:
        with self._lock:
            self._events.pop(run_id, None)
            return self._runs.pop(run_id, None) is not None

    def recover_stale_runs(self, *, reason: str) -> int:
        now = _utc_now()
        recovered = 0
        with self._lock:
            for run_id, run in list(self._runs.items()):
                if run.status in {RunStatus.QUEUED, RunStatus.RUNNING}:
                    self._runs[run_id] = run.model_copy(
                        update={
                            "status": RunStatus.FAILED,
                            "abort_reason": reason,
                            "updated_at": now,
                        }
                    )
                    recovered += 1
        return recovered

    def check_rate_limit(
        self,
        bucket_key: str,
        *,
        max_requests: int,
        window_seconds: int = 3600,
        now: datetime | None = None,
    ) -> bool:
        current = now or _utc_now()
        win_start = _window_start(current, window_seconds)
        cutoff = win_start - timedelta(seconds=window_seconds)
        with self._lock:
            stale = [key for key in self._rate_limits if key[1] < cutoff]
            for key in stale:
                del self._rate_limits[key]
            bucket = (bucket_key, win_start)
            count = self._rate_limits.get(bucket, 0)
            if count >= max_requests:
                return False
            self._rate_limits[bucket] = count + 1
            return True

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
    ) -> FingerprintCheckResult:
        current = now or _utc_now()
        new_expiry = current + timedelta(minutes=window_minutes)
        with self._lock:
            existing = self._fingerprints.get(fingerprint)
            if (
                not force
                and existing is not None
                and existing[6] > current
                and existing[2] != run_id
            ):
                e_repo, e_cmd, first_run_id, _last_run_id, hit_count, created_at, expires_at = (
                    existing
                )
                updated_hits = hit_count + 1
                self._fingerprints[fingerprint] = (
                    e_repo,
                    e_cmd,
                    first_run_id,
                    run_id,
                    updated_hits,
                    created_at,
                    expires_at,
                )
                return FingerprintCheckResult(
                    deduplicated=True,
                    prior_run_id=first_run_id,
                    hit_count=updated_hits,
                    expires_at=expires_at,
                )
            self._fingerprints[fingerprint] = (
                repo_key,
                test_command,
                run_id,
                run_id,
                1,
                current,
                new_expiry,
            )
            return FingerprintCheckResult(
                deduplicated=False,
                prior_run_id=None,
                hit_count=1,
                expires_at=new_expiry,
            )

    def count_recent_prs(
        self,
        repo_key: str,
        *,
        hours: int = 24,
        now: datetime | None = None,
    ) -> int:
        current = now or _utc_now()
        cutoff = current - timedelta(hours=hours)
        with self._lock:
            return sum(
                1
                for ev_repo, _run_id, _pr_url, created_at in self._pr_events
                if ev_repo == repo_key and created_at >= cutoff
            )

    def record_pr_opened(
        self,
        repo_key: str,
        *,
        run_id: str,
        pr_url: str | None = None,
        now: datetime | None = None,
    ) -> None:
        current = now or _utc_now()
        with self._lock:
            self._pr_events.append((repo_key, run_id, pr_url, current))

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
    ) -> PROutcomeRecord:
        current = now or _utc_now()
        with self._lock:
            existing = self._pr_outcomes.get(run_id)
            effective_bot_sha = bot_commit_sha or (existing.bot_commit_sha if existing else None)
            effective_human_edited = human_edited or (
                effective_bot_sha is not None
                and head_commit_sha is not None
                and head_commit_sha != effective_bot_sha
            )
            record = PROutcomeRecord(
                run_id=run_id,
                repo=repo,
                pr_number=pr_number,
                pr_url=pr_url,
                pr_state=pr_state,
                is_draft=is_draft,
                merged=merged,
                human_edited=effective_human_edited,
                bot_commit_sha=effective_bot_sha,
                head_commit_sha=head_commit_sha,
                synced_at=current,
                created_at=existing.created_at if existing else current,
            )
            self._pr_outcomes[run_id] = record
            return record

    def get_pr_outcome(self, run_id: str) -> PROutcomeRecord | None:
        with self._lock:
            return self._pr_outcomes.get(run_id)

    def list_pr_outcomes(self, limit: int = 10) -> list[PROutcomeRecord]:
        with self._lock:
            items = sorted(
                self._pr_outcomes.values(),
                key=lambda item: item.created_at,
                reverse=True,
            )
            return items[: max(1, limit)]

    def get_outcome_metrics(self) -> OutcomeMetrics:
        with self._lock:
            runs = list(self._runs.values())
            outcomes = list(self._pr_outcomes.values())
        return _compute_outcome_metrics(runs, outcomes)


_RUN_SELECT_COLUMNS = """
    id, status, fixture_id, repo_url, risk_level, risk_reasons,
    final_diff, pr_url, reviewer_note, abort_reason, usage_json,
    patched_files, proof_bundle_json, created_at, updated_at
"""


def _row_to_run(row: tuple[Any, ...]) -> RunRecord:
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


def _row_to_event(row: tuple[Any, ...]) -> RunEventRecord:
    return RunEventRecord(
        run_id=str(row[0]),
        seq=int(row[1]),
        event_type=str(row[2]),
        payload_json=dict(row[3] or {}),
        created_at=row[4],
    )


class PostgresRunRepository(RunRepository):
    def __init__(self, database_url: str, *, migration_url: str | None = None) -> None:
        self._database_url = database_url
        self._migration_url = migration_url or database_url

    def _connect(self, *, direct: bool = False) -> psycopg.Connection[Any]:
        target_url = self._migration_url if direct else self._database_url
        # prepare_threshold=None ensures compatibility with Neon PgBouncer transaction pooling.
        return psycopg.connect(target_url, autocommit=False, prepare_threshold=None)

    def ensure_schema(self) -> None:
        with self._connect(direct=True) as conn, conn.cursor() as cur:
            cur.execute(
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
                """
            )
            cur.execute(
                "ALTER TABLE runs ADD COLUMN IF NOT EXISTS proof_bundle_json JSONB"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS runs_created_at_idx ON runs (created_at DESC)"
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS run_events (
                    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
                    seq INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (run_id, seq)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS api_rate_limits (
                    bucket_key TEXT NOT NULL,
                    window_start TIMESTAMPTZ NOT NULL,
                    request_count INT NOT NULL,
                    PRIMARY KEY (bucket_key, window_start)
                )
                """
            )
            cur.execute(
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
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS pr_circuit_breaker_events (
                    id BIGSERIAL PRIMARY KEY,
                    repo_key TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    pr_url TEXT,
                    created_at TIMESTAMPTZ NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS pr_cb_repo_created_idx
                ON pr_circuit_breaker_events (repo_key, created_at DESC)
                """
            )
            cur.execute(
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
                """
            )
            conn.commit()

    def create_run(
        self,
        run_id: str,
        *,
        fixture_id: str,
        status: RunStatus = RunStatus.QUEUED,
        repo_url: str | None = None,
    ) -> RunRecord:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"""
                INSERT INTO runs (id, status, fixture_id, repo_url)
                VALUES (%s, %s, %s, %s)
                RETURNING {_RUN_SELECT_COLUMNS}
                """,
                (run_id, status.value, fixture_id, repo_url),
            )
            row = cur.fetchone()
            conn.commit()
        assert row is not None
        return _row_to_run(row)

    def get_run(self, run_id: str) -> RunRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"SELECT {_RUN_SELECT_COLUMNS} FROM runs WHERE id = %s",
                (run_id,),
            )
            row = cur.fetchone()
        return _row_to_run(row) if row is not None else None

    def list_runs(self, *, limit: int = 50) -> list[RunSummary]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, status, fixture_id, repo_url, risk_level, risk_reasons,
                       final_diff, pr_url, reviewer_note, abort_reason, usage_json,
                       created_at, updated_at
                FROM runs
                ORDER BY created_at DESC, id DESC
                LIMIT %s
                """,
                (limit,),
            )
            rows = cur.fetchall()
        return [
            RunSummary(
                id=str(r[0]),
                status=RunStatus(str(r[1])),
                fixture_id=str(r[2]),
                repo_url=str(r[3]) if r[3] is not None else None,
                risk_level=RiskLevel(str(r[4])) if r[4] is not None else None,
                risk_reasons=list(r[5] or []),
                final_diff=str(r[6] or ""),
                pr_url=str(r[7]) if r[7] is not None else None,
                reviewer_note=str(r[8]) if r[8] is not None else None,
                abort_reason=str(r[9]) if r[9] is not None else None,
                usage_json=list(r[10] or []),
                created_at=r[11],
                updated_at=r[12],
            )
            for r in rows
        ]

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
    ) -> RunRecord | None:
        assignments: list[str] = ["updated_at = NOW()"]
        params: list[Any] = []
        if status is not _UNSET:
            assignments.append("status = %s")
            params.append(status.value if isinstance(status, RunStatus) else status)
        if risk_level is not _UNSET:
            assignments.append("risk_level = %s")
            params.append(risk_level.value if isinstance(risk_level, RiskLevel) else risk_level)
        if risk_reasons is not _UNSET:
            assignments.append("risk_reasons = %s::jsonb")
            params.append(json.dumps(risk_reasons))
        if final_diff is not _UNSET:
            assignments.append("final_diff = %s")
            params.append(final_diff)
        if patched_files is not _UNSET:
            assignments.append("patched_files = %s::jsonb")
            params.append(json.dumps(patched_files))
        if proof_bundle_json is not _UNSET:
            if proof_bundle_json is None:
                assignments.append("proof_bundle_json = NULL")
            else:
                assignments.append("proof_bundle_json = %s::jsonb")
                params.append(json.dumps(proof_bundle_json))
        if pr_url is not _UNSET:
            assignments.append("pr_url = %s")
            params.append(pr_url)
        if reviewer_note is not _UNSET:
            assignments.append("reviewer_note = %s")
            params.append(reviewer_note)
        if abort_reason is not _UNSET:
            assignments.append("abort_reason = %s")
            params.append(abort_reason)
        if usage_json is not _UNSET:
            assignments.append("usage_json = %s::jsonb")
            params.append(json.dumps(usage_json))

        params.append(run_id)
        set_clause = ", ".join(assignments)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"""
                UPDATE runs
                SET {set_clause}
                WHERE id = %s
                RETURNING {_RUN_SELECT_COLUMNS}
                """,
                tuple(params),
            )
            row = cur.fetchone()
            conn.commit()
        return _row_to_run(row) if row is not None else None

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
        assignments: list[str] = ["status = %s", "updated_at = NOW()"]
        params: list[Any] = [new_status.value]
        if pr_url is not _UNSET:
            assignments.append("pr_url = %s")
            params.append(pr_url)
        if reviewer_note is not _UNSET:
            assignments.append("reviewer_note = %s")
            params.append(reviewer_note)
        if abort_reason is not _UNSET:
            assignments.append("abort_reason = %s")
            params.append(abort_reason)

        expected_vals = [s.value for s in expected_statuses]
        params.extend([run_id, expected_vals])
        set_clause = ", ".join(assignments)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"""
                UPDATE runs
                SET {set_clause}
                WHERE id = %s AND status = ANY(%s)
                RETURNING {_RUN_SELECT_COLUMNS}
                """,
                tuple(params),
            )
            row = cur.fetchone()
            conn.commit()
        return _row_to_run(row) if row is not None else None

    def append_event(
        self,
        run_id: str,
        event_type: str,
        payload_json: dict[str, Any],
    ) -> RunEventRecord:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (run_id,))
            cur.execute(
                """
                INSERT INTO run_events (run_id, seq, event_type, payload_json)
                SELECT %s, COALESCE(MAX(seq), 0) + 1, %s, %s::jsonb
                FROM run_events
                WHERE run_id = %s
                RETURNING run_id, seq, event_type, payload_json, created_at
                """,
                (run_id, event_type, json.dumps(payload_json), run_id),
            )
            row = cur.fetchone()
            conn.commit()
        assert row is not None
        return _row_to_event(row)

    def list_events(self, run_id: str, *, after_seq: int = 0) -> list[RunEventRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT run_id, seq, event_type, payload_json, created_at
                FROM run_events
                WHERE run_id = %s AND seq > %s
                ORDER BY seq ASC
                """,
                (run_id, after_seq),
            )
            rows = cur.fetchall()
        return [_row_to_event(r) for r in rows]

    def delete_run(self, run_id: str) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM runs WHERE id = %s", (run_id,))
            deleted = cur.rowcount
            conn.commit()
        return bool(deleted and deleted > 0)

    def recover_stale_runs(self, *, reason: str) -> int:
        now = _utc_now()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE runs
                SET status = %s,
                    abort_reason = %s,
                    updated_at = %s
                WHERE status = ANY(%s)
                """,
                (
                    RunStatus.FAILED.value,
                    reason,
                    now,
                    [RunStatus.QUEUED.value, RunStatus.RUNNING.value],
                ),
            )
            recovered = cur.rowcount or 0
            conn.commit()
        return int(recovered)

    def check_rate_limit(
        self,
        bucket_key: str,
        *,
        max_requests: int,
        window_seconds: int = 3600,
        now: datetime | None = None,
    ) -> bool:
        current = now or _utc_now()
        win_start = _window_start(current, window_seconds)
        cutoff = win_start - timedelta(seconds=window_seconds)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM api_rate_limits WHERE window_start < %s",
                (cutoff,),
            )
            cur.execute(
                """
                INSERT INTO api_rate_limits (bucket_key, window_start, request_count)
                VALUES (%s, %s, 1)
                ON CONFLICT (bucket_key, window_start)
                DO UPDATE SET request_count = api_rate_limits.request_count + 1
                WHERE api_rate_limits.request_count < %s
                RETURNING request_count
                """,
                (bucket_key, win_start, max_requests),
            )
            row = cur.fetchone()
            conn.commit()
        return row is not None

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
    ) -> FingerprintCheckResult:
        current = now or _utc_now()
        new_expiry = current + timedelta(minutes=window_minutes)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (fingerprint,))
            cur.execute(
                """
                SELECT first_run_id, hit_count, expires_at
                FROM failure_fingerprints
                WHERE fingerprint = %s
                """,
                (fingerprint,),
            )
            existing = cur.fetchone()
            if (
                not force
                and existing is not None
                and existing[2] > current
                and str(existing[0]) != run_id
            ):
                first_run_id = str(existing[0])
                hit_count = int(existing[1]) + 1
                expires_at: datetime = existing[2]
                cur.execute(
                    """
                    UPDATE failure_fingerprints
                    SET last_run_id = %s, hit_count = %s, updated_at = %s
                    WHERE fingerprint = %s
                    """,
                    (run_id, hit_count, current, fingerprint),
                )
                conn.commit()
                return FingerprintCheckResult(
                    deduplicated=True,
                    prior_run_id=first_run_id,
                    hit_count=hit_count,
                    expires_at=expires_at,
                )

            cur.execute(
                """
                INSERT INTO failure_fingerprints (
                    fingerprint, repo_key, test_command, first_run_id, last_run_id,
                    hit_count, expires_at, created_at, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, 1, %s, %s, %s)
                ON CONFLICT (fingerprint) DO UPDATE SET
                    repo_key = EXCLUDED.repo_key,
                    test_command = EXCLUDED.test_command,
                    first_run_id = EXCLUDED.first_run_id,
                    last_run_id = EXCLUDED.last_run_id,
                    hit_count = 1,
                    expires_at = EXCLUDED.expires_at,
                    created_at = EXCLUDED.created_at,
                    updated_at = EXCLUDED.updated_at
                """,
                (
                    fingerprint,
                    repo_key,
                    test_command,
                    run_id,
                    run_id,
                    new_expiry,
                    current,
                    current,
                ),
            )
            conn.commit()
        return FingerprintCheckResult(
            deduplicated=False,
            prior_run_id=None,
            hit_count=1,
            expires_at=new_expiry,
        )

    def count_recent_prs(
        self,
        repo_key: str,
        *,
        hours: int = 24,
        now: datetime | None = None,
    ) -> int:
        current = now or _utc_now()
        cutoff = current - timedelta(hours=hours)
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT COUNT(*)
                FROM pr_circuit_breaker_events
                WHERE repo_key = %s AND created_at >= %s
                """,
                (repo_key, cutoff),
            )
            row = cur.fetchone()
        return int(row[0]) if row is not None else 0

    def record_pr_opened(
        self,
        repo_key: str,
        *,
        run_id: str,
        pr_url: str | None = None,
        now: datetime | None = None,
    ) -> None:
        current = now or _utc_now()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO pr_circuit_breaker_events (repo_key, run_id, pr_url, created_at)
                VALUES (%s, %s, %s, %s)
                """,
                (repo_key, run_id, pr_url, current),
            )
            conn.commit()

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
    ) -> PROutcomeRecord:
        current = now or _utc_now()
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO pr_outcomes (
                    run_id, repo, pr_number, pr_url, pr_state, is_draft, merged,
                    human_edited, bot_commit_sha, head_commit_sha, synced_at, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (run_id) DO UPDATE SET
                    repo = EXCLUDED.repo,
                    pr_number = EXCLUDED.pr_number,
                    pr_url = EXCLUDED.pr_url,
                    pr_state = EXCLUDED.pr_state,
                    is_draft = EXCLUDED.is_draft,
                    merged = EXCLUDED.merged,
                    bot_commit_sha = COALESCE(EXCLUDED.bot_commit_sha, pr_outcomes.bot_commit_sha),
                    head_commit_sha = COALESCE(
                        EXCLUDED.head_commit_sha, pr_outcomes.head_commit_sha
                    ),
                    human_edited = (
                        EXCLUDED.human_edited
                        OR (
                            COALESCE(EXCLUDED.bot_commit_sha, pr_outcomes.bot_commit_sha)
                            IS NOT NULL
                            AND EXCLUDED.head_commit_sha IS NOT NULL
                            AND EXCLUDED.head_commit_sha
                                <> COALESCE(EXCLUDED.bot_commit_sha, pr_outcomes.bot_commit_sha)
                        )
                    ),
                    synced_at = EXCLUDED.synced_at
                RETURNING run_id, repo, pr_number, pr_url, pr_state, is_draft, merged,
                          human_edited, bot_commit_sha, head_commit_sha, synced_at, created_at
                """,
                (
                    run_id,
                    repo,
                    pr_number,
                    pr_url,
                    pr_state,
                    is_draft,
                    merged,
                    human_edited,
                    bot_commit_sha,
                    head_commit_sha,
                    current,
                    current,
                ),
            )
            row = cur.fetchone()
            conn.commit()
        assert row is not None
        return _row_to_pr_outcome(row)

    def get_pr_outcome(self, run_id: str) -> PROutcomeRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT run_id, repo, pr_number, pr_url, pr_state, is_draft, merged,
                       human_edited, bot_commit_sha, head_commit_sha, synced_at, created_at
                FROM pr_outcomes
                WHERE run_id = %s
                """,
                (run_id,),
            )
            row = cur.fetchone()
        return _row_to_pr_outcome(row) if row is not None else None

    def list_pr_outcomes(self, limit: int = 10) -> list[PROutcomeRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT run_id, repo, pr_number, pr_url, pr_state, is_draft, merged,
                       human_edited, bot_commit_sha, head_commit_sha, synced_at, created_at
                FROM pr_outcomes
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (max(1, min(limit, 50)),),
            )
            rows = cur.fetchall()
        return [_row_to_pr_outcome(r) for r in rows]

    def get_outcome_metrics(self) -> OutcomeMetrics:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"SELECT {_RUN_SELECT_COLUMNS} FROM runs"
            )
            run_rows = cur.fetchall()
            cur.execute(
                """
                SELECT run_id, repo, pr_number, pr_url, pr_state, is_draft, merged,
                       human_edited, bot_commit_sha, head_commit_sha, synced_at, created_at
                FROM pr_outcomes
                """
            )
            outcome_rows = cur.fetchall()
        runs = [_row_to_run(r) for r in run_rows]
        outcomes = [_row_to_pr_outcome(r) for r in outcome_rows]
        return _compute_outcome_metrics(runs, outcomes)


def _row_to_pr_outcome(row: tuple[Any, ...]) -> PROutcomeRecord:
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


_VERIFIED_STATUSES = frozenset(
    {
        RunStatus.VERIFIED,
        RunStatus.READY_FOR_PR,
        RunStatus.AWAITING_APPROVAL,
        RunStatus.APPROVING,
        RunStatus.PR_OPENED,
        RunStatus.REJECTED,
    }
)


def _compute_outcome_metrics(
    runs: Sequence[RunRecord],
    outcomes: Sequence[PROutcomeRecord],
) -> OutcomeMetrics:
    total_runs = len(runs)
    verified_runs = sum(1 for r in runs if r.status in _VERIFIED_STATUSES)
    dedup_runs = sum(1 for r in runs if r.status == RunStatus.DEDUPLICATED)
    by_language: dict[str, int] = {"python": 0, "node": 0}
    costs: list[float] = []
    for run in runs:
        bundle = run.proof_bundle_json
        if isinstance(bundle, dict):
            repro = bundle.get("reproduction")
            if isinstance(repro, dict):
                lang = repro.get("language")
                if lang == "node":
                    by_language["node"] += 1
                else:
                    by_language["python"] += 1
            budget = bundle.get("budget")
            if isinstance(budget, dict):
                cost = budget.get("estimated_cost_usd")
                if isinstance(cost, (int, float)):
                    costs.append(float(cost))
        elif run.fixture_id.startswith("ts_"):
            by_language["node"] += 1
        elif run.status in _VERIFIED_STATUSES:
            by_language["python"] += 1

    avg_cost = round(sum(costs) / len(costs), 6) if costs else 0.0
    tracked_prs = len(outcomes)
    merged_prs = sum(1 for o in outcomes if o.merged or o.pr_state.upper() == "MERGED")
    closed_prs = sum(1 for o in outcomes if (not o.merged) and o.pr_state.upper() == "CLOSED")
    open_prs = sum(1 for o in outcomes if (not o.merged) and o.pr_state.upper() == "OPEN")
    human_edited_prs = sum(1 for o in outcomes if o.human_edited)
    decided = merged_prs + closed_prs
    merge_rate = round(merged_prs / decided, 4) if decided > 0 else None

    return OutcomeMetrics(
        total_runs=total_runs,
        verified_runs=verified_runs,
        deduplicated_runs=dedup_runs,
        by_language=by_language,
        avg_estimated_cost_usd=avg_cost,
        tracked_prs=tracked_prs,
        merged_prs=merged_prs,
        closed_prs=closed_prs,
        open_prs=open_prs,
        human_edited_prs=human_edited_prs,
        merge_acceptance_rate=merge_rate,
    )
