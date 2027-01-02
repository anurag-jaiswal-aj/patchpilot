from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from agent.policy import LoadedPolicy
from agent.schemas import (
    AuditVerdict,
    LLMUsageRecord,
    ProofBudget,
    ProofBundle,
    ProofPolicy,
    ProofReproduction,
    ProofSignature,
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


_OPTIONAL_REPRO_KEYS = (
    "deps_installed",
    "deps_skipped",
    "deps_binary_only",
    "language",
    "fs_isolated",
    "isolation_mode",
    "regression_command",
    "regression_passed",
    "verified_test_count",
)
_EXCLUDED_HASH_KEYS = frozenset({"bundle_sha256", "signature"})


def _decode_b64_key(raw_b64: str, *, expected_len: int, label: str) -> bytes:
    cleaned = raw_b64.strip()
    if not cleaned:
        raise ValueError(f"{label} must not be empty")
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    try:
        decoded = (
            base64.urlsafe_b64decode(padded)
            if ("-" in padded or "_" in padded)
            else base64.b64decode(padded, validate=True)
        )
    except Exception as exc:
        raise ValueError(f"{label} is not valid base64") from exc
    if len(decoded) != expected_len:
        raise ValueError(
            f"{label} must decode to exactly {expected_len} bytes (got {len(decoded)})"
        )
    return decoded


def public_key_id(raw_public_key: bytes) -> str:
    return hashlib.sha256(raw_public_key).hexdigest()[:12]


def derive_public_key_info(private_key_b64: str) -> dict[str, str]:
    seed = _decode_b64_key(private_key_b64, expected_len=32, label="Ed25519 private key")
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "algorithm": "ed25519",
        "key_id": public_key_id(raw_pub),
        "public_key": base64.b64encode(raw_pub).decode("ascii"),
    }


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _strip_null_optional_fields(payload: Mapping[str, Any]) -> dict[str, Any]:
    cleaned = {k: v for k, v in payload.items() if k not in _EXCLUDED_HASH_KEYS}
    repro = cleaned.get("reproduction")
    if isinstance(repro, Mapping):
        cleaned["reproduction"] = {
            k: v for k, v in repro.items() if not (k in _OPTIONAL_REPRO_KEYS and v is None)
        }
    return cleaned


def compute_bundle_sha256(payload_without_hash: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_json(_strip_null_optional_fields(payload_without_hash)))


def sign_proof_bundle(bundle: ProofBundle, private_key_b64: str) -> ProofBundle:
    if not verify_proof_bundle(bundle):
        raise ValueError("Cannot sign proof bundle with invalid bundle_sha256")
    seed = _decode_b64_key(private_key_b64, expected_len=32, label="Ed25519 private key")
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    sig_bytes = priv.sign(bundle.bundle_sha256.encode("utf-8"))
    signature = ProofSignature(
        algorithm="ed25519",
        key_id=public_key_id(raw_pub),
        public_key=base64.b64encode(raw_pub).decode("ascii"),
        signature=base64.b64encode(sig_bytes).decode("ascii"),
        signed_at=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
    )
    return bundle.model_copy(update={"signature": signature})


def verify_proof_signature(
    bundle: ProofBundle,
    expected_public_key_b64: str | None = None,
    *,
    allow_embedded_key: bool = False,
) -> tuple[bool, str]:
    if not verify_proof_bundle(bundle):
        return False, "bundle_sha256 mismatch (proof content tampered)"
    sig = bundle.signature
    if sig is None:
        return False, "Proof bundle is unsigned"
    if sig.algorithm != "ed25519":
        return False, f"Unsupported signature algorithm: {sig.algorithm!r}"
    if (expected_public_key_b64 is None or not expected_public_key_b64.strip()) and (
        not allow_embedded_key
    ):
        return (
            False,
            "Refusing to trust public key embedded inside ProofBundle; pass "
            "--public-key or --public-key-url (or --allow-untrusted-embedded-key "
            "for local debugging)",
        )
    try:
        actual_pub = _decode_b64_key(
            sig.public_key, expected_len=32, label="Proof public key"
        )
        sig_bytes = _decode_b64_key(
            sig.signature, expected_len=64, label="Proof signature"
        )
    except ValueError as exc:
        return False, str(exc)

    computed_key_id = public_key_id(actual_pub)
    if sig.key_id != computed_key_id:
        return False, f"key_id mismatch (expected {computed_key_id}, got {sig.key_id})"

    if expected_public_key_b64 is not None and expected_public_key_b64.strip():
        try:
            expected_pub = _decode_b64_key(
                expected_public_key_b64, expected_len=32, label="Expected public key"
            )
        except ValueError as exc:
            return False, str(exc)
        if not hmac.compare_digest(actual_pub, expected_pub):
            return False, "Signer public key does not match expected key"

    try:
        Ed25519PublicKey.from_public_bytes(actual_pub).verify(
            sig_bytes, bundle.bundle_sha256.encode("utf-8")
        )
    except InvalidSignature:
        return False, "Invalid Ed25519 signature"
    return True, f"Verified Ed25519 signature (key {sig.key_id})"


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
    signing_private_key: str | None = None,
) -> ProofBundle:
    total_in = sum(item.input_tokens for item in usage)
    total_out = sum(item.output_tokens for item in usage)

    # Round floats before hashing so JSONB round-trips in Postgres keep hashes identical.
    rounded_elapsed = round(max(0.0, elapsed_seconds), 3)
    rounded_cost = round(estimate_cost_usd(usage), 6)

    effective_net_disabled = (
        reproduction.network_disabled
        if reproduction.network_disabled is not None
        else network_disabled
    )
    proof_repro = ProofReproduction(
        command=list(repro_command),
        exit_code=reproduction.exit_code,
        matched_exception=reproduction.matched_exception,
        sandbox_provider=sandbox_provider,
        network_disabled=effective_net_disabled,
        flaky_checks_passed=reproduction.flaky_checks_passed,
        deps_installed=reproduction.deps_installed,
        deps_skipped=reproduction.deps_skipped,
        deps_binary_only=reproduction.deps_binary_only,
        language=reproduction.language,
        fs_isolated=reproduction.fs_isolated,
        isolation_mode=reproduction.isolation_mode,
        regression_command=verification.regression_command,
        regression_passed=verification.regression_passed,
        verified_test_count=getattr(verification, "verified_test_count", None),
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

    bundle = ProofBundle(
        bundle_version="1.0",
        bundle_sha256=bundle_sha256,
        reproduction=proof_repro,
        verification=proof_verify,
        policy=proof_policy,
        audit=audit_verdict,
        budget=proof_budget,
    )
    if signing_private_key and signing_private_key.strip():
        return sign_proof_bundle(bundle, signing_private_key)
    return bundle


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
    iso_label = f", {repro.isolation_mode}" if repro.isolation_mode else ""
    lang_label = f", lang={repro.language}" if repro.language else ""
    reg_label = (
        ""
        if repro.regression_passed is None
        else f", regression={'PASS' if repro.regression_passed else 'FAIL'}"
    )
    deps_lines: list[str] = []
    if repro.deps_installed:
        if repro.language == "node":
            mode = "--ignore-scripts"
        else:
            mode = "wheels only" if repro.deps_binary_only else "quarantined"
        deps_lines.append(
            f"- **Quarantined Deps ({mode}):** `{'`, `'.join(repro.deps_installed)}`"
        )
    if repro.deps_skipped:
        deps_lines.append(
            f"- **Skipped Deps:** `{'`, `'.join(repro.deps_skipped)}`"
        )
    attestation_lines: list[str] = []
    if bundle.signature is not None:
        sig = bundle.signature
        attestation_lines.append(
            f"- **Attestation:** Ed25519 · key `{sig.key_id}` · "
            'verify via `patchpilot verify-proof proof.json --public-key "<PINNED_PUBKEY>"` '
            "(do NOT trust the key embedded in this bundle; pin out-of-band or use "
            "`--public-key-url https://<trusted-host>/api/public-key`)"
        )
        attestation_lines.append(
            f"- **Embedded Public Key (untrusted; compare with pinned key):** `{sig.public_key}`"
        )
    attestation_row = (
        [
            f"| Attestation | Ed25519 · key `{bundle.signature.key_id}` | "
            f"verify with `--public-key` (`GET /api/public-key`) |"
        ]
        if bundle.signature is not None
        else []
    )
    lines = [
        "### Proof-Carrying PR Card",
        "",
        "| Check | Result | Proof Detail |",
        "| --- | --- | --- |",
        (
            f"| Reproduction | `exit {repro.exit_code}` "
            f"(matched={repro.matched_exception}) | "
            f"`{repro.sandbox_provider}` ({net_label}{iso_label}{lang_label}), "
            f"flaky_checks={repro.flaky_checks_passed} |"
        ),
        (
            f"| Verification | `exit {verify.exit_code}` | "
            f"{len(verify.files_touched)} file(s), "
            f"`+{verify.lines_added}/-{verify.lines_deleted}`, "
            f"diff `{verify.diff_sha256[:12]}`{reg_label} |"
        ),
        (
            f"| Policy & Risk | `{policy.risk_level.value}` | "
            f"source=`{policy.source}`, "
            f"policy `{policy.policy_sha256[:12]}` |"
        ),
        f"| Cross-Model Audit | {audit_summary} | {len(audit.findings)} finding(s) |",
        *attestation_row,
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
        *(
            [f"- **Regression Command:** `{' '.join(repro.regression_command)}`"]
            if repro.regression_command
            else []
        ),
        *deps_lines,
        *attestation_lines,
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
