from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from agent.policy import load_policy_from_workspace
from agent.risk_gate import assess_patch_risk
from agent.schemas import (
    AuditVerdict,
    ProofBundle,
    ReproductionResult,
    VerificationResult,
)
from cli import main as cli_main
from config import Settings
from db.runs import InMemoryRunRepository
from integrations.proof_bundle import (
    build_proof_bundle,
    derive_public_key_info,
    render_proof_card_markdown,
    sign_proof_bundle,
    verify_proof_bundle,
    verify_proof_signature,
)
from main import create_app


def _fresh_seed_b64(*, urlsafe: bool = False) -> str:
    raw = os.urandom(32)
    return (base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)).decode("ascii")


def _sample_bundle(*, signing_private_key: str | None = None) -> ProofBundle:
    diff = "--- a/src/app.py\n+++ b/src/app.py\n-return 1\n+return 2\n"
    loaded = load_policy_from_workspace({})
    risk = assess_patch_risk(diff, ["src/app.py"], policy=loaded.policy)
    return build_proof_bundle(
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
        sandbox_provider="vercel",
        network_disabled=True,
        signing_private_key=signing_private_key,
    )


def test_ed25519_sign_verify_roundtrip_and_tamper_detection() -> None:
    seed_b64 = _fresh_seed_b64(urlsafe=True)
    pub_info = derive_public_key_info(seed_b64)
    other_pub = derive_public_key_info(_fresh_seed_b64())["public_key"]

    unsigned = _sample_bundle()
    assert unsigned.signature is None
    assert verify_proof_bundle(unsigned) is True
    ok_unsigned, msg_unsigned = verify_proof_signature(unsigned)
    assert ok_unsigned is False
    assert "unsigned" in msg_unsigned.lower()

    signed = _sample_bundle(signing_private_key=seed_b64)
    assert signed.signature is not None
    assert signed.bundle_sha256 == unsigned.bundle_sha256
    assert signed.signature.algorithm == "ed25519"
    assert signed.signature.key_id == pub_info["key_id"]
    assert signed.signature.public_key == pub_info["public_key"]

    # Default refuses embedded key (must pin --public-key or opt into allow_embedded_key).
    ok_unpinned, msg_unpinned = verify_proof_signature(signed)
    assert ok_unpinned is False
    assert "refusing to trust" in msg_unpinned.lower()

    ok, msg = verify_proof_signature(signed, allow_embedded_key=True)
    assert ok is True
    assert pub_info["key_id"] in msg
    ok_pinned, _ = verify_proof_signature(signed, expected_public_key_b64=pub_info["public_key"])
    assert ok_pinned is True

    ok_wrong, msg_wrong = verify_proof_signature(signed, expected_public_key_b64=other_pub)
    assert ok_wrong is False
    assert "does not match" in msg_wrong.lower()

    tampered = signed.model_copy(
        update={"budget": signed.budget.model_copy(update={"patch_attempts": 9})}
    )
    ok_tamper, msg_tamper = verify_proof_signature(tampered, allow_embedded_key=True)
    assert ok_tamper is False
    assert "tampered" in msg_tamper.lower()

    md = render_proof_card_markdown(signed)
    assert f"Ed25519 · key `{pub_info['key_id']}`" in md
    assert "GET /api/public-key" in md
    assert 'patchpilot verify-proof proof.json --public-key "<PINNED_PUBKEY>"' in md
    assert f"--public-key {pub_info['public_key']}" not in md


def test_signing_legacy_unsigned_bundle_preserves_sha256() -> None:
    seed_b64 = _fresh_seed_b64()
    legacy_payload = {
        "bundle_version": "1.0",
        "bundle_sha256": "16893aa9027f58a728856c3ab511525f04edd88ec56534bbc758fb892b77584b",
        "reproduction": {
            "command": [
                "pytest",
                "-q",
                "tests/test_billing.py::test_free_shipping_uses_discounted_subtotal_and_floors_coupon",
            ],
            "exit_code": 1,
            "matched_exception": True,
            "sandbox_provider": "docker",
            "network_disabled": True,
            "flaky_checks_passed": 1,
        },
        "verification": {
            "command": ["pytest", "-q"],
            "exit_code": 0,
            "diff_sha256": "b9a04d5e2d0f7b31cbc3b3f21f8d53ec65e2a19c8e3d2ab586a1735573b69151",
            "files_touched": ["src/billing.py"],
            "lines_added": 3,
            "lines_deleted": 3,
        },
        "policy": {
            "source": "defaults",
            "policy_sha256": "2804a3035b3c020bc32c41ef48403088fdb9d7ee92524164097ac93b4e3bea3c",
            "risk_level": "LOW",
            "risk_reasons": [],
        },
        "audit": {
            "approved": True,
            "severity": "LOW",
            "findings": [],
            "auditor_provider": "groq",
            "auditor_model": "openai/gpt-oss-120b",
            "skipped": False,
            "skip_reason": None,
        },
        "budget": {
            "steps_used": 7,
            "max_steps": 11,
            "patch_attempts": 1,
            "elapsed_seconds": 5.42,
            "total_input_tokens": 2097,
            "total_output_tokens": 714,
            "estimated_cost_usd": 0.000535,
        },
    }
    unsigned = ProofBundle.model_validate(legacy_payload)
    signed = sign_proof_bundle(unsigned, seed_b64)
    assert signed.bundle_sha256 == legacy_payload["bundle_sha256"]
    assert verify_proof_bundle(signed) is True
    assert verify_proof_signature(
        signed,
        expected_public_key_b64=derive_public_key_info(seed_b64)["public_key"],
    )[0] is True


@pytest.mark.anyio
async def test_public_key_endpoint_configured_and_unset() -> None:
    app_unset = create_app(
        settings=Settings(_env_file=None, patchpilot_signing_private_key=None),  # type: ignore[call-arg]
        repository=InMemoryRunRepository(),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_unset), base_url="http://test"
    ) as client:
        resp = await client.get("/api/public-key")
    assert resp.status_code == 200
    assert resp.json() == {"configured": False}

    seed_b64 = _fresh_seed_b64()
    expected = derive_public_key_info(seed_b64)
    app_set = create_app(
        settings=Settings(  # type: ignore[call-arg]
            _env_file=None,
            patchpilot_signing_private_key=SecretStr(seed_b64),
        ),
        repository=InMemoryRunRepository(),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app_set), base_url="http://test"
    ) as client:
        resp2 = await client.get("/api/public-key")
    assert resp2.status_code == 200
    body = resp2.json()
    assert body == {"configured": True, **expected}
    assert seed_b64 not in json.dumps(body)


def test_cli_verify_proof_exit_codes(tmp_path: Path) -> None:
    seed_b64 = _fresh_seed_b64()
    pub_info = derive_public_key_info(seed_b64)
    other_pub = derive_public_key_info(_fresh_seed_b64())["public_key"]

    signed = _sample_bundle(signing_private_key=seed_b64)
    signed_path = tmp_path / "signed.json"
    signed_path.write_text(signed.model_dump_json(indent=2), encoding="utf-8")

    # Wrapped inside RunDetailResponse / AgentRunResult style object
    wrapped_path = tmp_path / "wrapped.json"
    wrapped_path.write_text(json.dumps({"proof_bundle": signed.model_dump(mode="json")}))

    unsigned = _sample_bundle()
    unsigned_path = tmp_path / "unsigned.json"
    unsigned_path.write_text(unsigned.model_dump_json(indent=2), encoding="utf-8")

    tampered = signed.model_copy(
        update={"budget": signed.budget.model_copy(update={"steps_used": 99})}
    )
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(tampered.model_dump_json(indent=2), encoding="utf-8")

    # Signed bundles fail by default without --public-key / --public-key-url.
    assert cli_main(["verify-proof", str(signed_path)]) == 1
    assert cli_main(["verify-proof", str(wrapped_path)]) == 1
    assert (
        cli_main(["verify-proof", str(signed_path), "--public-key", pub_info["public_key"]]) == 0
    )
    assert (
        cli_main(["verify-proof", str(wrapped_path), "--public-key", pub_info["public_key"]]) == 0
    )
    assert cli_main(["verify-proof", str(signed_path), "--allow-untrusted-embedded-key"]) == 0
    assert cli_main(["verify-proof", str(signed_path), "--public-key", other_pub]) == 1
    assert cli_main(["verify-proof", str(unsigned_path)]) == 0
    assert (
        cli_main(["verify-proof", str(unsigned_path), "--public-key", pub_info["public_key"]]) == 1
    )
    assert cli_main(["verify-proof", str(tampered_path)]) == 1
