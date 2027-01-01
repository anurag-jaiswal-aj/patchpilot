from __future__ import annotations

import json
import threading
from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import UTC, datetime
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
