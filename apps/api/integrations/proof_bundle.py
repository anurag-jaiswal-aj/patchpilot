from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from agent.policy import LoadedPolicy
from agent.schemas import (
    AuditVerdict,
    LLMUsageRecord,
    ProofBudget,
    ProofBundle,
    ProofPolicy,
    ProofReproduction,
    ProofVerification,
    ReproductionResult,
    RiskAssessment,
    VerificationResult,
)

# Static reference API list rates (USD per 1M input / output tokens).
# PatchPilot runs on $0 free tiers; these figures represent reference API value only.
_REFERENCE_RATES_PER_1M_USD: dict[str, tuple[float, float]] = {
    "gemini-3.5-flash-lite": (0.10, 0.40),
    "gemini-3.8-flash": (0.30, 2.50),
    "openai/gpt-oss-120b": (0.15, 0.60),
    "qwen/qwen3.8-27b": (0.20, 0.60),
}


_OPTIONAL_REPRO_KEYS = ("deps_installed", "deps_skipped", "deps_binary_only")


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _strip_null_optional_fields(payload: Mapping[str, Any]) -> dict[str, Any]:
    cleaned = {k: v for k, v in payload.items() if k != "bundle_sha256"}
    repro = cleaned.get("reproduction")
    if isinstance(repro, Mapping):
        cleaned["reproduction"] = {
            k: v for k, v in repro.items() if not (k in _OPTIONAL_REPRO_KEYS and v is None)
        }
    return cleaned


def compute_bundle_sha256(payload_without_hash: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_json(_strip_null_optional_fields(payload_without_hash)))


def estimate_cost_usd(usage: Sequence[LLMUsageRecord]) -> float:
    total = 0.0
    for item in usage:
        rates = _REFERENCE_RATES_PER_1M_USD.get(item.model)
        if rates is None:
            continue
        in_rate, out_rate = rates
        total += (item.input_tokens * in_rate + item.output_tokens * out_rate) / 1_000_000.0
    return round(total, 6)


def build_proof_bundle(
    *,
    repro_command: Sequence[str],
    verify_command: Sequence[str],
    reproduction: ReproductionResult,
    verification: VerificationResult,
    unified_diff: str,
    loaded_policy: LoadedPolicy,
    risk_assessment: RiskAssessment,
    audit_verdict: AuditVerdict,
    steps_used: int,
    max_steps: int,
    patch_attempts: int,
    elapsed_seconds: float,
    usage: Sequence[LLMUsageRecord],
    sandbox_provider: str = "docker",
    network_disabled: bool = True,
) -> ProofBundle:
    total_in = sum(item.input_tokens for item in usage)
    total_out = sum(item.output_tokens for item in usage)

    # Round floats before hashing so JSONB round-trips in Postgres keep hashes identical.
    rounded_elapsed = round(max(0.0, elapsed_seconds), 3)
    rounded_cost = round(estimate_cost_usd(usage), 6)

    proof_repro = ProofReproduction(
        command=list(repro_command),
        exit_code=reproduction.exit_code,
        matched_exception=reproduction.matched_exception,
        sandbox_provider=sandbox_provider,
        network_disabled=network_disabled,
        flaky_checks_passed=reproduction.flaky_checks_passed,
        deps_installed=reproduction.deps_installed,
        deps_skipped=reproduction.deps_skipped,
        deps_binary_only=reproduction.deps_binary_only,
    )
    proof_verify = ProofVerification(
        command=list(verify_command),
        exit_code=verification.exit_code,
        diff_sha256=sha256_hex(unified_diff),
        files_touched=list(risk_assessment.files_touched),
        lines_added=risk_assessment.lines_added,
        lines_deleted=risk_assessment.lines_deleted,
    )
    proof_policy = ProofPolicy(
        source=loaded_policy.source,
        policy_sha256=loaded_policy.policy_sha256,
        risk_level=risk_assessment.level,
        risk_reasons=list(risk_assessment.reasons),
    )
    proof_budget = ProofBudget(
        steps_used=steps_used,
        max_steps=max_steps,
        patch_attempts=patch_attempts,
        elapsed_seconds=rounded_elapsed,
        total_input_tokens=total_in,
        total_output_tokens=total_out,
        estimated_cost_usd=rounded_cost,
    )

    body_without_hash: dict[str, Any] = {
        "bundle_version": "1.0",
        "reproduction": proof_repro.model_dump(mode="json"),
        "verification": proof_verify.model_dump(mode="json"),
        "policy": proof_policy.model_dump(mode="json"),
        "audit": audit_verdict.model_dump(mode="json"),
        "budget": proof_budget.model_dump(mode="json"),
    }
    bundle_sha256 = compute_bundle_sha256(body_without_hash)

    return ProofBundle(
        bundle_version="1.0",
        bundle_sha256=bundle_sha256,
        reproduction=proof_repro,
        verification=proof_verify,
        policy=proof_policy,
        audit=audit_verdict,
        budget=proof_budget,
    )


def verify_proof_bundle(bundle: ProofBundle) -> bool:
    payload = bundle.model_dump(mode="json")
    expected = compute_bundle_sha256(payload)
    return bundle.bundle_sha256 == expected


def render_proof_card_markdown(bundle: ProofBundle) -> str:
    repro = bundle.reproduction
    verify = bundle.verification
    policy = bundle.policy
    audit = bundle.audit
    budget = bundle.budget

    audit_summary = (
        f"SKIPPED ({audit.skip_reason or 'unavailable'})"
        if audit.skipped
        else (
            f"{'APPROVED' if audit.approved else 'FLAGGED'} · `{audit.severity}` "
            f"({audit.auditor_provider}/{audit.auditor_model})"
        )
    )
    risk_reasons_md = (
        "\n".join(f"- {reason}" for reason in policy.risk_reasons)
        if policy.risk_reasons
        else "- No high-risk rules triggered."
    )
    audit_findings_md = (
        "\n".join(f"- {finding}" for finding in audit.findings)
        if audit.findings
        else "- No findings reported."
    )
    net_label = "network=off" if repro.network_disabled else "network=on"
    deps_lines: list[str] = []
    if repro.deps_installed:
        mode = "wheels only" if repro.deps_binary_only else "quarantined"
        deps_lines.append(
            f"- **Quarantined Deps ({mode}):** `{'`, `'.join(repro.deps_installed)}`"
        )
    if repro.deps_skipped:
        deps_lines.append(
            f"- **Skipped Deps:** `{'`, `'.join(repro.deps_skipped)}`"
        )
    lines = [
        "### Proof-Carrying PR Card",
        "",
        "| Check | Result | Proof Detail |",
        "| --- | --- | --- |",
        (
            f"| Reproduction | `exit {repro.exit_code}` "
            f"(matched={repro.matched_exception}) | "
            f"`{repro.sandbox_provider}` ({net_label}), "
            f"flaky_checks={repro.flaky_checks_passed} |"
        ),
        (
            f"| Verification | `exit {verify.exit_code}` | "
            f"{len(verify.files_touched)} file(s), "
            f"`+{verify.lines_added}/-{verify.lines_deleted}`, "
            f"diff `{verify.diff_sha256[:12]}` |"
        ),
        (
            f"| Policy & Risk | `{policy.risk_level.value}` | "
            f"source=`{policy.source}`, "
            f"policy `{policy.policy_sha256[:12]}` |"
        ),
        f"| Cross-Model Audit | {audit_summary} | {len(audit.findings)} finding(s) |",
        (
            f"| Hard Budgets | {budget.steps_used}/{budget.max_steps} steps, "
            f"{budget.patch_attempts} retry(s) | "
            f"{budget.elapsed_seconds:.3f}s, "
            f"{budget.total_input_tokens}+{budget.total_output_tokens} tok, "
            f"est. ref. API cost `${budget.estimated_cost_usd:.6f}` |"
        ),
        "",
        "<details>",
        "<summary>Verification &amp; Integrity Proof</summary>",
        "",
        f"- **Bundle Version:** `{bundle.bundle_version}`",
        f"- **Bundle SHA-256:** `{bundle.bundle_sha256}`",
        f"- **Diff SHA-256:** `{verify.diff_sha256}`",
        f"- **Policy SHA-256:** `{policy.policy_sha256}`",
        f"- **Repro Command:** `{' '.join(repro.command)}`",
        f"- **Verify Command:** `{' '.join(verify.command)}`",
        *deps_lines,
        "",
        "**Risk Gate Reasons**",
        risk_reasons_md,
        "",
        "**Auditor Findings**",
        audit_findings_md,
        "",
        "</details>",
        "",
        f"> `bundle_sha256`: `{bundle.bundle_sha256}`",
    ]
    return "\n".join(lines)
