from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from typing import Any

import psycopg

from agent.schemas import RunStatus
from db.schema import (
    RUN_SELECT_COLUMNS,
    FingerprintCheckResult,
    OutcomeMetrics,
    PROutcomeRecord,
    RunRecord,
    row_to_pr_outcome,
    row_to_run,
    utc_now,
    window_start,
)

ConnectFn = Callable[[], psycopg.Connection[Any]]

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


def compute_outcome_metrics(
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


def pg_check_rate_limit(
    connect: ConnectFn,
    bucket_key: str,
    *,
    max_requests: int,
    window_seconds: int = 3600,
    now: datetime | None = None,
) -> bool:
    current = now or utc_now()
    win_start = window_start(current, window_seconds)
    cutoff = win_start - timedelta(seconds=window_seconds)
    with connect() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM api_rate_limits WHERE window_start < %s", (cutoff,))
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


def pg_check_and_record_fingerprint(
    connect: ConnectFn,
    fingerprint: str,
    *,
    repo_key: str,
    test_command: str,
    run_id: str,
    window_minutes: int,
    force: bool = False,
    now: datetime | None = None,
) -> FingerprintCheckResult:
    current = now or utc_now()
    new_expiry = current + timedelta(minutes=window_minutes)
    with connect() as conn, conn.cursor() as cur:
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


def pg_count_recent_prs(
    connect: ConnectFn,
    repo_key: str,
    *,
    hours: int = 24,
    now: datetime | None = None,
) -> int:
    current = now or utc_now()
    cutoff = current - timedelta(hours=hours)
    with connect() as conn, conn.cursor() as cur:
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


def pg_record_pr_opened(
    connect: ConnectFn,
    repo_key: str,
    *,
    run_id: str,
    pr_url: str | None = None,
    now: datetime | None = None,
) -> None:
    current = now or utc_now()
    with connect() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO pr_circuit_breaker_events (repo_key, run_id, pr_url, created_at)
            VALUES (%s, %s, %s, %s)
            """,
            (repo_key, run_id, pr_url, current),
        )
        conn.commit()


def pg_upsert_pr_outcome(
    connect: ConnectFn,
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
    current = now or utc_now()
    with connect() as conn, conn.cursor() as cur:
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
    return row_to_pr_outcome(row)


def pg_get_pr_outcome(connect: ConnectFn, run_id: str) -> PROutcomeRecord | None:
    with connect() as conn, conn.cursor() as cur:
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
    return row_to_pr_outcome(row) if row is not None else None


def pg_list_pr_outcomes(connect: ConnectFn, limit: int = 10) -> list[PROutcomeRecord]:
    with connect() as conn, conn.cursor() as cur:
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
    return [row_to_pr_outcome(r) for r in rows]


def pg_get_outcome_metrics(connect: ConnectFn) -> OutcomeMetrics:
    with connect() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT {RUN_SELECT_COLUMNS} FROM runs")
        run_rows = cur.fetchall()
        cur.execute(
            """
            SELECT run_id, repo, pr_number, pr_url, pr_state, is_draft, merged,
                   human_edited, bot_commit_sha, head_commit_sha, synced_at, created_at
            FROM pr_outcomes
            """
        )
        outcome_rows = cur.fetchall()
    runs = [row_to_run(r) for r in run_rows]
    outcomes = [row_to_pr_outcome(r) for r in outcome_rows]
    return compute_outcome_metrics(runs, outcomes)
