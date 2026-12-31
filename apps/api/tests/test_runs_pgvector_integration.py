from __future__ import annotations

from uuid import uuid4

import pytest

from agent.schemas import RiskLevel, RunStatus
from config import Settings
from db.runs import PostgresRunRepository


@pytest.mark.pgvector
def test_postgres_runs_and_events_atomic_transitions() -> None:
    settings = Settings()
    assert settings.database_url is not None, "DATABASE_URL must be configured in .env"
    repo = PostgresRunRepository(settings.database_url.get_secret_value())
    repo.ensure_schema()

    run_id = f"test-{uuid4().hex}"
    try:
        created = repo.create_run(
            run_id,
            fixture_id="sample_bug_01",
            status=RunStatus.QUEUED,
            repo_url="https://github.com/acme/demo",
        )
        assert created.id == run_id
        assert created.status == RunStatus.QUEUED

        updated = repo.update_run(
            run_id,
            status=RunStatus.AWAITING_APPROVAL,
            risk_level=RiskLevel.HIGH,
            risk_reasons=["Touches auth/security file(s): auth.py"],
            final_diff="--- a/auth.py\n+++ b/auth.py\n-a\n+b\n",
            patched_files={"auth.py": "b\n"},
            usage_json=[{"task": "triage", "in": 10}],
        )
        assert updated is not None
        assert updated.risk_level == RiskLevel.HIGH
        assert updated.patched_files == {"auth.py": "b\n"}

        e1 = repo.append_event(run_id, "run.started", {"step": 0})
        e2 = repo.append_event(run_id, "risk_gate.evaluated", {"level": "HIGH"})
        e3 = repo.append_event(run_id, "run.completed", {"status": "AWAITING_APPROVAL"})
        assert [e1.seq, e2.seq, e3.seq] == [1, 2, 3]
        assert [e.event_type for e in repo.list_events(run_id, after_seq=1)] == [
            "risk_gate.evaluated",
            "run.completed",
        ]

        # Atomic guard: first wins, second gets None.
        first = repo.transition_status(
            run_id,
            expected_statuses=[RunStatus.AWAITING_APPROVAL],
            new_status=RunStatus.APPROVING,
            reviewer_note="ok",
        )
        second = repo.transition_status(
            run_id,
            expected_statuses=[RunStatus.AWAITING_APPROVAL],
            new_status=RunStatus.REJECTED,
            reviewer_note="too late",
        )
        assert first is not None and first.status == RunStatus.APPROVING
        assert second is None

        done = repo.transition_status(
            run_id,
            expected_statuses=[RunStatus.APPROVING],
            new_status=RunStatus.PR_OPENED,
            pr_url="https://github.com/acme/demo/pull/1",
        )
        assert done is not None and done.pr_url == "https://github.com/acme/demo/pull/1"

        summaries = repo.list_runs(limit=20)
        matched = [s for s in summaries if s.id == run_id]
        assert len(matched) == 1
        assert not hasattr(matched[0], "patched_files")
    finally:
        repo.delete_run(run_id)
