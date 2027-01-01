from __future__ import annotations

from agent.policy import load_policy_from_workspace
from agent.risk_gate import assess_patch_risk
from agent.schemas import (
    AuditVerdict,
    LLMUsageRecord,
    ModelTask,
    ReproductionResult,
    VerificationResult,
)
from integrations.proof_bundle import (
    build_proof_bundle,
    estimate_cost_usd,
    render_proof_card_markdown,
    verify_proof_bundle,
)


def _make_bundle(diff: str, *, elapsed: float = 4.123456) -> tuple[str, str]:
    loaded = load_policy_from_workspace({})
    risk = assess_patch_risk(diff, ["src/billing.py"], policy=loaded.policy)
    bundle = build_proof_bundle(
        repro_command=["pytest", "-q", "tests/test_billing.py::test_total"],
        verify_command=["pytest", "-q"],
        reproduction=ReproductionResult(
            reproduced=True,
            exit_code=1,
            matched_exception=True,
            matched_test_id=True,
            stdout="FAILED",
            stderr="",
            timed_out=False,
            reason="reproduced",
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
        loaded_policy=loaded,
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
        elapsed_seconds=elapsed,
        usage=[
            LLMUsageRecord(
                task=ModelTask.TRIAGE,
                provider="gemini",
                model="gemini-3.5-flash-lite",
                attempts=1,
                input_tokens=1000,
                output_tokens=500,
            ),
            LLMUsageRecord(
                task=ModelTask.PATCH,
                provider="gemini",
                model="gemini-3.8-flash",
                attempts=1,
                input_tokens=2000,
                output_tokens=1000,
            ),
        ],
        sandbox_provider="docker",
        network_disabled=True,
    )
    assert verify_proof_bundle(bundle) is True
    assert bundle.budget.elapsed_seconds == 4.123
    assert bundle.budget.estimated_cost_usd == 0.0034
    return bundle.bundle_sha256, bundle.verification.diff_sha256


def test_proof_bundle_hash_is_deterministic_and_tamper_evident() -> None:
    diff_a = "--- a/src/billing.py\n+++ b/src/billing.py\n-return 1\n+return 2\n"
    diff_b = "--- a/src/billing.py\n+++ b/src/billing.py\n-return 1\n+return 3\n"
    hash_a1, diff_hash_a = _make_bundle(diff_a)
    hash_a2, _ = _make_bundle(diff_a, elapsed=4.123499)  # rounds to same 4.123
    hash_b, diff_hash_b = _make_bundle(diff_b)

    assert hash_a1 == hash_a2
    assert diff_hash_a != diff_hash_b
    assert hash_a1 != hash_b

    loaded = load_policy_from_workspace({})
    risk = assess_patch_risk(diff_a, ["src/billing.py"], policy=loaded.policy)
    bundle = build_proof_bundle(
        repro_command=["pytest", "-q"],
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
            flaky_checks_passed=1,
        ),
        verification=VerificationResult(
            passed=True,
            exit_code=0,
            stdout="ok",
            stderr="",
            timed_out=False,
        ),
        unified_diff=diff_a,
        loaded_policy=loaded,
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
        elapsed_seconds=1.25,
        usage=[],
    )
    tampered = bundle.model_copy(
        update={
            "budget": bundle.budget.model_copy(update={"patch_attempts": 99}),
        }
    )
    assert verify_proof_bundle(bundle) is True
    assert verify_proof_bundle(tampered) is False


def test_estimate_cost_usd_unknown_model_is_zero() -> None:
    cost = estimate_cost_usd(
        [
            LLMUsageRecord(
                task=ModelTask.PATCH,
                provider="custom",
                model="unknown-local-model",
                attempts=1,
                input_tokens=50_000,
                output_tokens=20_000,
            )
        ]
    )
    assert cost == 0.0


def test_render_proof_card_markdown_contains_table_details_and_hash() -> None:
    diff = "--- a/src/billing.py\n+++ b/src/billing.py\n-return 1\n+return 2\n"
    loaded = load_policy_from_workspace({})
    risk = assess_patch_risk(diff, ["src/billing.py"], policy=loaded.policy)
    bundle = build_proof_bundle(
        repro_command=["pytest", "-q", "tests/test_billing.py::test_total"],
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
        loaded_policy=loaded,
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
        elapsed_seconds=2.5,
        usage=[],
    )
    md = render_proof_card_markdown(bundle)
    assert "### Proof-Carrying PR Card" in md
    assert "| Check | Result | Proof Detail |" in md
    assert "est. ref. API cost" in md
    assert "<details>" in md
    assert bundle.bundle_sha256 in md
    assert "network=off" in md
    assert "flaky_checks=2" in md
