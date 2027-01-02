from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime
from typing import Any

import psycopg

from agent.schemas import RiskLevel, RunStatus
from db.memory import InMemoryRunRepository
from db.outcomes import (
    compute_outcome_metrics,
    pg_check_and_record_fingerprint,
    pg_check_rate_limit,
    pg_count_recent_prs,
    pg_get_outcome_metrics,
    pg_get_pr_outcome,
    pg_list_pr_outcomes,
    pg_record_pr_opened,
    pg_upsert_pr_outcome,
)
from db.schema import (
    _UNSET,
    RUN_SELECT_COLUMNS,
    SCHEMA_STATEMENTS,
    FingerprintCheckResult,
    OutcomeMetrics,
    PROutcomeRecord,
    RepositoryRateLimiter,
    RunEventRecord,
    RunRecord,
    RunRepository,
    RunSummary,
    row_to_event,
    row_to_pr_outcome,
    row_to_run,
    to_summary,
    utc_now,
    window_start,
)

# Backwards-compatible aliases for callers and tests.
_RUN_SELECT_COLUMNS = RUN_SELECT_COLUMNS
_row_to_run = row_to_run
_row_to_event = row_to_event
_row_to_pr_outcome = row_to_pr_outcome
_window_start = window_start
_utc_now = utc_now
_to_summary = to_summary
_compute_outcome_metrics = compute_outcome_metrics

__all__ = [
    "FingerprintCheckResult",
    "InMemoryRunRepository",
    "OutcomeMetrics",
    "PROutcomeRecord",
    "PostgresRunRepository",
    "RepositoryRateLimiter",
    "RunEventRecord",
    "RunRecord",
    "RunRepository",
    "RunSummary",
]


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
            for statement in SCHEMA_STATEMENTS:
                cur.execute(statement)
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
                RETURNING {RUN_SELECT_COLUMNS}
                """,
                (run_id, status.value, fixture_id, repo_url),
            )
            row = cur.fetchone()
            conn.commit()
        assert row is not None
        return row_to_run(row)

    def get_run(self, run_id: str) -> RunRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                f"SELECT {RUN_SELECT_COLUMNS} FROM runs WHERE id = %s",
                (run_id,),
            )
            row = cur.fetchone()
        return row_to_run(row) if row is not None else None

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
                RETURNING {RUN_SELECT_COLUMNS}
                """,
                tuple(params),
            )
            row = cur.fetchone()
            conn.commit()
        return row_to_run(row) if row is not None else None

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
                RETURNING {RUN_SELECT_COLUMNS}
                """,
                tuple(params),
            )
            row = cur.fetchone()
            conn.commit()
        return row_to_run(row) if row is not None else None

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
        return row_to_event(row)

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
        return [row_to_event(r) for r in rows]

    def delete_run(self, run_id: str) -> bool:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM runs WHERE id = %s", (run_id,))
            deleted = cur.rowcount
            conn.commit()
        return bool(deleted and deleted > 0)

    def recover_stale_runs(self, *, reason: str) -> int:
        now = utc_now()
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
        return pg_check_rate_limit(
            self._connect,
            bucket_key,
            max_requests=max_requests,
            window_seconds=window_seconds,
            now=now,
        )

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
        return pg_check_and_record_fingerprint(
            self._connect,
            fingerprint,
            repo_key=repo_key,
            test_command=test_command,
            run_id=run_id,
            window_minutes=window_minutes,
            force=force,
            now=now,
        )

    def count_recent_prs(
        self,
        repo_key: str,
        *,
        hours: int = 24,
        now: datetime | None = None,
    ) -> int:
        return pg_count_recent_prs(self._connect, repo_key, hours=hours, now=now)

    def record_pr_opened(
        self,
        repo_key: str,
        *,
        run_id: str,
        pr_url: str | None = None,
        now: datetime | None = None,
    ) -> None:
        pg_record_pr_opened(self._connect, repo_key, run_id=run_id, pr_url=pr_url, now=now)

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
        return pg_upsert_pr_outcome(
            self._connect,
            run_id=run_id,
            repo=repo,
            pr_number=pr_number,
            pr_url=pr_url,
            pr_state=pr_state,
            is_draft=is_draft,
            merged=merged,
            human_edited=human_edited,
            bot_commit_sha=bot_commit_sha,
            head_commit_sha=head_commit_sha,
            now=now,
        )

    def get_pr_outcome(self, run_id: str) -> PROutcomeRecord | None:
        return pg_get_pr_outcome(self._connect, run_id)

    def list_pr_outcomes(self, limit: int = 10) -> list[PROutcomeRecord]:
        return pg_list_pr_outcomes(self._connect, limit=limit)

    def get_outcome_metrics(self) -> OutcomeMetrics:
        return pg_get_outcome_metrics(self._connect)
