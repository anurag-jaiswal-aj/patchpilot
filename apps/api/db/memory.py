from __future__ import annotations

import threading
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from agent.schemas import RiskLevel, RunStatus
from db.outcomes import compute_outcome_metrics
from db.schema import (
    _UNSET,
    FingerprintCheckResult,
    OutcomeMetrics,
    PROutcomeRecord,
    RunEventRecord,
    RunRecord,
    RunRepository,
    RunSummary,
    to_summary,
    utc_now,
    window_start,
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
        now = utc_now()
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
            return [to_summary(r) for r in ordered[:limit]]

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
            updates: dict[str, Any] = {"updated_at": utc_now()}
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
            updates: dict[str, Any] = {"status": new_status, "updated_at": utc_now()}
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
                created_at=utc_now(),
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
        now = utc_now()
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
        current = now or utc_now()
        win_start = window_start(current, window_seconds)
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
        current = now or utc_now()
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
        current = now or utc_now()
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
        current = now or utc_now()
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
        current = now or utc_now()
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
        return compute_outcome_metrics(runs, outcomes)
