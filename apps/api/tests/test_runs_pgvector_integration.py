from __future__ import annotations

from uuid import uuid4

import pytest

from agent.policy import load_policy_from_workspace
from agent.risk_gate import assess_patch_risk
from agent.schemas import (
    AuditVerdict,
    LLMUsageRecord,
    ModelTask,
    ProofBundle,
    ReproductionResult,
    RiskLevel,
    RunStatus,
    VerificationResult,
)
from config import Settings
from db.runs import PostgresRunRepository
from integrations.proof_bundle import build_proof_bundle, verify_proof_bundle


@pytest.mark.pgvector
def test_postgres_runs_and_events_atomic_transitions() -> None:
    settings = Settings()
    assert settings.database_url is not None, "DATABASE_URL must be configured in .env"
    repo = PostgresRunRepository(
        settings.database_url.get_secret_value(),
        migration_url=(
            settings.database_url_unpooled.get_secret_value()
            if settings.database_url_unpooled
            else None
        ),
    )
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

        diff = "--- a/auth.py\n+++ b/auth.py\n-a\n+b\n"
        loaded_policy = load_policy_from_workspace({})
        risk = assess_patch_risk(diff, ["auth.py"], policy=loaded_policy.policy)
        bundle = build_proof_bundle(
            repro_command=["pytest", "-q", "tests/test_auth.py::test_login"],
            verify_command=["pytest", "-q"],
            reproduction=ReproductionResult(
                reproduced=True,
                exit_code=1,
                matched_exception=True,
                matched_test_id=True,
                stdout="FAILED",
                stderr="",
                timed_out=False,
                reason="ok",
                flaky_checks_passed=2,
            ),
            verification=VerificationResult(
                passed=True,
                exit_code=0,
                stdout="1 passed",
                stderr="",
                timed_out=False,
            ),
            unified_diff=diff,
            loaded_policy=loaded_policy,
            risk_assessment=risk,
            audit_verdict=AuditVerdict(
                approved=True,
                severity="LOW",
                findings=[],
                auditor_provider="groq",
                auditor_model="openai/gpt-oss-120b",
            ),
            steps_used=7,
            max_steps=11,
            patch_attempts=1,
            elapsed_seconds=3.14159,
            usage=[
                LLMUsageRecord(
                    task=ModelTask.PATCH,
                    provider="gemini",
                    model="gemini-3.8-flash",
                    attempts=1,
                    input_tokens=1500,
                    output_tokens=600,
                )
            ],
        )

        # Ensure migration call stays idempotent against an existing schema.
        repo.ensure_schema()

        updated = repo.update_run(
            run_id,
            status=RunStatus.AWAITING_APPROVAL,
            risk_level=RiskLevel.HIGH,
            risk_reasons=["Touches auth/security file(s): auth.py"],
            final_diff=diff,
            patched_files={"auth.py": "b\n"},
            proof_bundle_json=bundle.model_dump(mode="json"),
            usage_json=[{"task": "triage", "in": 10}],
        )
        assert updated is not None
        assert updated.risk_level == RiskLevel.HIGH
        assert updated.patched_files == {"auth.py": "b\n"}
        assert updated.proof_bundle_json is not None

        reloaded = repo.get_run(run_id)
        assert reloaded is not None
        assert reloaded.proof_bundle_json is not None
        reloaded_bundle = ProofBundle.model_validate(reloaded.proof_bundle_json)
        assert verify_proof_bundle(reloaded_bundle) is True
        assert reloaded_bundle.bundle_sha256 == bundle.bundle_sha256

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
        assert not hasattr(matched[0], "proof_bundle_json")
    finally:
        repo.delete_run(run_id)
