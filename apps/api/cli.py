from __future__ import annotations

import argparse
import json
import shlex
import sys
from collections.abc import Sequence
from pathlib import Path

from agent.grader import grade_external_patch
from agent.graph import BudgetConfig, run_remediation
from agent.languages import validate_test_command
from agent.router import LLMRouter
from agent.schemas import FailureReport, ProofBundle, RunStatus
from agent.workspace import capture_failure_trace, load_workspace
from config import Settings
from integrations.proof_bundle import (
    compute_bundle_sha256,
    verify_proof_bundle,
    verify_proof_signature,
)
from observability.langfuse_tracer import build_tracer
from retrieval.embeddings import GeminiEmbeddingProvider
from retrieval.hybrid import HybridCodeRetriever
from retrieval.store import PgVectorRetrievalStore
from sandbox.factory import build_sandbox_provider

_IGNORED_DIRS = {"__pycache__", ".pytest_cache", ".git", ".mypy_cache", ".ruff_cache", ".venv"}
_FIXTURE_META_FILES = {"failure.txt", "metadata.json"}


def load_fixture(fixture_dir: Path) -> tuple[FailureReport, dict[str, str]]:
    resolved = fixture_dir.resolve()
    if not resolved.is_dir():
        raise FileNotFoundError(f"Fixture directory does not exist: {resolved}")

    failure_path = resolved / "failure.txt"
    if not failure_path.is_file():
        raise FileNotFoundError(f"Missing failure.txt in fixture: {resolved}")

    metadata: dict[str, object] = {}
    metadata_path = resolved / "metadata.json"
    if metadata_path.is_file():
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

    raw_cmd = metadata.get("test_command")
    test_command = (
        [str(part) for part in raw_cmd]
        if isinstance(raw_cmd, list) and raw_cmd
        else ["pytest", "-q"]
    )
    failing_test = metadata.get("failing_test")
    expected_exc = metadata.get("expected_exception")

    report = FailureReport(
        fixture_id=str(metadata.get("fixture_id") or resolved.name),
        raw_trace=failure_path.read_text(encoding="utf-8"),
        test_command=test_command,
        failing_test_hint=str(failing_test) if failing_test else None,
        expected_exception_hint=str(expected_exc) if expected_exc else None,
    )

    workspace_files: dict[str, str] = {}
    for file_path in sorted(resolved.rglob("*")):
        if not file_path.is_file():
            continue
        rel = file_path.relative_to(resolved)
        if any(part in _IGNORED_DIRS for part in rel.parts):
            continue
        if rel.as_posix() in _FIXTURE_META_FILES or file_path.name == ".env":
            continue
        workspace_files[rel.as_posix()] = file_path.read_text(encoding="utf-8")

    return report, workspace_files


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="patchpilot",
        description="Run PatchPilot autonomous remediation loop in an isolated sandbox.",
    )
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument(
        "--fixture",
        type=Path,
        default=None,
        help="Path to a bug fixture directory containing failure.txt and test files.",
    )
    target.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Path to a real Python repository directory (no metadata.json required).",
    )
    parser.add_argument(
        "--failure-log",
        type=Path,
        default=None,
        help="Path to a failing test log file (used with --repo; runs test command if omitted).",
    )
    parser.add_argument(
        "--test-command",
        type=str,
        default=None,
        help="Custom test command (e.g. 'pytest -q -m \"not slow\"').",
    )
    parser.add_argument(
        "--regression-command",
        type=str,
        default=None,
        help="Optional full-suite regression command run after targeted test passes.",
    )
    parser.add_argument(
        "--write-patch",
        type=Path,
        default=None,
        help="Write the verified unified diff to a .patch file.",
    )
    parser.add_argument(
        "--sandbox",
        choices=("docker", "vercel", "ci_runner"),
        default=None,
        help="Override SANDBOX_PROVIDER for this run.",
    )
    parser.add_argument(
        "--allow-host-exec",
        action="store_true",
        help="Explicit opt-in for ci_runner outside GitHub Actions (testing only).",
    )
    parser.add_argument(
        "--python-bin",
        type=str,
        default=None,
        help="Optional Python interpreter path for ci_runner sandbox.",
    )
    parser.add_argument("--max-steps", type=int, default=None, help="Override AGENT_MAX_STEPS.")
    parser.add_argument(
        "--max-retries", type=int, default=None, help="Override AGENT_MAX_PATCH_RETRIES."
    )
    parser.add_argument(
        "--max-seconds",
        type=float,
        default=None,
        help="Override AGENT_MAX_WALL_CLOCK_SECONDS.",
    )
    parser.add_argument(
        "--hybrid",
        action="store_true",
        help="Enable pgvector + FTS hybrid retrieval with RRF fusion (degrades to BM25 on error).",
    )
    parser.add_argument(
        "--flaky-check",
        action="store_true",
        help="Re-run reproduction once more inside the sandbox to abort flaky tests.",
    )
    parser.add_argument("--json", action="store_true", help="Emit full AgentRunResult as JSON.")
    return parser.parse_args(argv)


def _build_retriever(settings: Settings, *, hybrid: bool) -> HybridCodeRetriever:
    store: PgVectorRetrievalStore | None = None
    embedder: GeminiEmbeddingProvider | None = None
    if hybrid and settings.database_url and settings.gemini_api_key:
        migration_url = (
            settings.database_url_unpooled.get_secret_value()
            if settings.database_url_unpooled
            else None
        )
        store = PgVectorRetrievalStore(
            settings.database_url.get_secret_value(),
            migration_url=migration_url,
            embedding_dim=settings.embedding_dimensions,
        )
        embedder = GeminiEmbeddingProvider(settings=settings)
    return HybridCodeRetriever(
        store=store,
        embedding_provider=embedder,
        mode=settings.retrieval_mode,
        pgvector_min_files=settings.retrieval_pgvector_min_files,
        top_k_chunks=settings.retrieval_top_k_chunks,
        top_k_files=settings.retrieval_top_k_files,
        rrf_k=settings.retrieval_rrf_k,
        max_total_chars=settings.retrieval_max_total_chars,
    )


def _fetch_pinned_public_key(url: str) -> str:
    import httpx

    cleaned = url.strip()
    if not cleaned.startswith("https://"):
        raise ValueError("--public-key-url must use https://")
    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        resp = client.get(cleaned, headers={"Accept": "application/json"})
        resp.raise_for_status()
        data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Public key endpoint returned non-object JSON")
    if data.get("configured") is False:
        raise ValueError("Public key endpoint reports signing key is not configured")
    pub = data.get("public_key")
    alg = data.get("algorithm")
    if alg != "ed25519" or not isinstance(pub, str) or not pub.strip():
        raise ValueError("Public key endpoint returned invalid Ed25519 schema")
    return pub.strip()


def _run_verify_proof(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="patchpilot verify-proof",
        description=(
            "Verify SHA-256 integrity and Ed25519 signature of a ProofBundle JSON "
            "against a pinned public key."
        ),
    )
    parser.add_argument(
        "bundle_path",
        type=Path,
        help="Path to a ProofBundle JSON file (or RunDetailResponse / AgentRunResult JSON).",
    )
    key_group = parser.add_mutually_exclusive_group()
    key_group.add_argument(
        "--public-key",
        type=str,
        default=None,
        help="Expected base64-encoded 32-byte Ed25519 public key.",
    )
    key_group.add_argument(
        "--public-key-url",
        type=str,
        default=None,
        help="HTTPS URL of a trusted PatchPilot GET /api/public-key endpoint.",
    )
    parser.add_argument(
        "--allow-untrusted-embedded-key",
        action="store_true",
        help="Local debugging only: verify against the key embedded inside the bundle.",
    )
    args = parser.parse_args(argv)
    if not args.bundle_path.is_file():
        print(f"Error: Proof bundle file not found: {args.bundle_path}", file=sys.stderr)
        return 1
    try:
        raw = json.loads(args.bundle_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error: Failed to read proof bundle JSON: {exc}", file=sys.stderr)
        return 1
    if not isinstance(raw, dict):
        print("Error: Proof bundle JSON must be an object.", file=sys.stderr)
        return 1

    candidate = raw.get("proof_bundle") if isinstance(raw.get("proof_bundle"), dict) else raw
    if not isinstance(candidate, dict):
        print("Error: Missing proof_bundle object in JSON.", file=sys.stderr)
        return 1
    try:
        bundle = ProofBundle.model_validate(candidate)
    except Exception as exc:
        print(f"Error: Invalid ProofBundle schema: {exc}", file=sys.stderr)
        return 1

    if not verify_proof_bundle(bundle) or compute_bundle_sha256(candidate) != bundle.bundle_sha256:
        print("INVALID: bundle_sha256 mismatch (proof content tampered).", file=sys.stderr)
        return 1

    expected_pub: str | None = args.public_key
    if args.public_key_url:
        try:
            expected_pub = _fetch_pinned_public_key(args.public_key_url)
        except Exception as exc:
            print(f"Error: Failed to fetch --public-key-url: {exc}", file=sys.stderr)
            return 1

    if bundle.signature is not None or (expected_pub and expected_pub.strip()):
        allow_embedded = bool(args.allow_untrusted_embedded_key and not expected_pub)
        ok, message = verify_proof_signature(
            bundle,
            expected_public_key_b64=expected_pub,
            allow_embedded_key=allow_embedded,
        )
        if not ok:
            print(f"INVALID: {message}", file=sys.stderr)
            return 1
        if allow_embedded:
            print(
                "WARNING: Verified against untrusted embedded key — proves internal "
                "consistency only, NOT provenance!",
                file=sys.stderr,
            )
        print(f"VALID: bundle_sha256={bundle.bundle_sha256} | {message}")
        return 0

    print(f"VALID (unsigned): bundle_sha256={bundle.bundle_sha256}")
    return 0


def _run_grade_patch(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="patchpilot grade-patch",
        description=(
            "Verify, tamper-check, risk-gate, and seal a ProofBundle for any external patch diff."
        ),
    )
    parser.add_argument("--repo", type=Path, required=True, help="Target repository directory.")
    parser.add_argument(
        "--diff",
        type=str,
        required=True,
        help="Path to unified diff file, or '-' to read from stdin.",
    )
    parser.add_argument(
        "--test-cmd",
        type=str,
        required=True,
        help="Targeted failing test command (e.g. 'pytest -q tests/test_foo.py').",
    )
    parser.add_argument(
        "--regression-cmd",
        type=str,
        default=None,
        help="Optional full-suite regression command run after targeted test passes.",
    )
    parser.add_argument(
        "--out-proof",
        type=Path,
        default=None,
        help="Optional output path to write the sealed ProofBundle JSON.",
    )
    parser.add_argument(
        "--sandbox",
        choices=("docker", "vercel", "ci_runner"),
        default=None,
        help="Override SANDBOX_PROVIDER for grading.",
    )
    parser.add_argument(
        "--no-flaky-check",
        action="store_true",
        help="Run baseline reproduction once instead of twice.",
    )
    parser.add_argument(
        "--allow-host-exec",
        action="store_true",
        help="Explicit opt-in for ci_runner outside GitHub Actions (testing only).",
    )
    parser.add_argument(
        "--audit",
        action="store_true",
        help="Run optional cross-model LLM diff audit when API keys are configured.",
    )
    parser.add_argument("--json", action="store_true", help="Emit GradeResult JSON.")
    args = parser.parse_args(argv)

    if args.diff == "-":
        patch_diff = sys.stdin.read()
    else:
        diff_path = Path(args.diff)
        if not diff_path.is_file():
            print(f"Error: Diff file not found: {diff_path}", file=sys.stderr)
            return 1
        patch_diff = diff_path.read_text(encoding="utf-8")

    try:
        test_cmd = validate_test_command(args.test_cmd)
        reg_cmd = validate_test_command(args.regression_cmd) if args.regression_cmd else None
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    settings = Settings()
    if args.sandbox is not None:
        settings = settings.model_copy(update={"sandbox_provider": args.sandbox})
    sandbox = build_sandbox_provider(settings, allow_host_exec=bool(args.allow_host_exec))
    if not sandbox.is_available():
        print(
            f"Error: Sandbox provider '{settings.sandbox_provider}' is not reachable/configured.",
            file=sys.stderr,
        )
        return 1

    loaded = load_workspace(args.repo)
    audit_router: LLMRouter | None = None
    if args.audit and (settings.gemini_api_key or settings.groq_api_key):
        audit_router = LLMRouter(settings=settings)

    result = grade_external_patch(
        workspace_files=loaded.files,
        patch_diff=patch_diff,
        test_command=test_cmd,
        regression_command=reg_cmd,
        sandbox=sandbox,
        sandbox_provider_name=settings.sandbox_provider,
        router=audit_router,
        flaky_check=not args.no_flaky_check,
        signing_private_key=(
            settings.patchpilot_signing_private_key.get_secret_value()
            if settings.patchpilot_signing_private_key
            else None
        ),
        timeout_seconds=settings.sandbox_timeout_seconds,
        network_disabled=(settings.sandbox_provider != "ci_runner"),
    )

    if args.out_proof is not None and result.proof_bundle is not None:
        out_path = args.out_proof.resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(result.proof_bundle.model_dump_json(indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(result.model_dump_json(indent=2))
    else:
        print(f"Verdict:  {result.verdict}")
        print(f"Status:   {result.status}")
        print(f"Targeted: {'PASS' if result.targeted_passed else 'FAIL'}")
        if result.regression_passed is not None:
            print(f"Regress:  {'PASS' if result.regression_passed else 'FAIL'}")
        if result.files_touched:
            print(f"Files:    {', '.join(result.files_touched)}")
        for reason in result.reasons:
            print(f"Reason:   {reason}")
        if result.proof_bundle is not None:
            print(f"ProofSHA: {result.proof_bundle.bundle_sha256}")

    if result.verdict == "CHECKS_PASSED":
        return 0
    if result.verdict == "NEEDS_APPROVAL":
        return 2
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "verify-proof":
        return _run_verify_proof(raw_argv[1:])
    if raw_argv and raw_argv[0] == "grade-patch":
        return _run_grade_patch(raw_argv[1:])
    args = _parse_args(raw_argv)
    settings = Settings()
    if args.sandbox is not None:
        settings = settings.model_copy(update={"sandbox_provider": args.sandbox})
    budget = BudgetConfig(
        max_steps=args.max_steps if args.max_steps is not None else settings.agent_max_steps,
        max_patch_retries=(
            args.max_retries
            if args.max_retries is not None
            else settings.agent_max_patch_retries
        ),
        max_wall_clock_seconds=(
            args.max_seconds
            if args.max_seconds is not None
            else settings.agent_max_wall_clock_seconds
        ),
        sandbox_timeout_seconds=settings.sandbox_timeout_seconds,
    )
    sandbox = build_sandbox_provider(
        settings,
        allow_host_exec=bool(args.allow_host_exec),
        python_bin=args.python_bin,
    )
    if not sandbox.is_available():
        print(
            f"Error: Sandbox provider '{settings.sandbox_provider}' is not reachable/configured.",
            file=sys.stderr,
        )
        return 2

    parsed_test_cmd = shlex.split(args.test_command) if args.test_command else None
    if args.test_command is not None and not parsed_test_cmd:
        print("Error: --test-command must not be empty.", file=sys.stderr)
        return 2
    parsed_reg_cmd = (
        validate_test_command(args.regression_command) if args.regression_command else None
    )

    verify_command: list[str] | None = parsed_test_cmd
    if args.fixture is not None:
        report, workspace_files = load_fixture(args.fixture)
        if parsed_test_cmd is not None:
            report = report.model_copy(update={"test_command": parsed_test_cmd})
    else:
        loaded = load_workspace(args.repo)
        workspace_files = loaded.files
        effective_cmd = parsed_test_cmd or ["pytest", "-q"]
        verify_command = effective_cmd
        if args.failure_log is not None:
            raw_trace = args.failure_log.read_text(encoding="utf-8")
        else:
            captured, _capture_result = capture_failure_trace(
                workspace_files,
                effective_cmd,
                sandbox,
                timeout_seconds=settings.sandbox_timeout_seconds,
            )
            if captured is None:
                if args.json:
                    print(
                        json.dumps(
                            {"fixture_id": loaded.repo_id, "status": "NO_FAILURE"},
                            indent=2,
                        )
                    )
                else:
                    print("No failing tests detected; exiting without calling LLMs.")
                return 0
            raw_trace = captured
        report = FailureReport(
            fixture_id=loaded.repo_id,
            raw_trace=raw_trace,
            test_command=effective_cmd,
        )

    router = LLMRouter(settings=settings)
    retriever = _build_retriever(settings, hybrid=bool(args.hybrid))
    tracer = build_tracer(settings)
    result = run_remediation(
        report=report,
        workspace_files=workspace_files,
        router=router,
        sandbox=sandbox,
        retriever=retriever,
        budget=budget,
        tracer=tracer,
        flaky_check=bool(args.flaky_check),
        sandbox_provider=settings.sandbox_provider,
        network_disabled=(settings.sandbox_provider != "ci_runner"),
        verify_command=verify_command,
        regression_command=parsed_reg_cmd,
        signing_private_key=(
            settings.patchpilot_signing_private_key.get_secret_value()
            if settings.patchpilot_signing_private_key
            else None
        ),
    )

    if args.write_patch is not None and result.final_diff:
        patch_path = args.write_patch.resolve()
        patch_path.parent.mkdir(parents=True, exist_ok=True)
        patch_path.write_text(result.final_diff, encoding="utf-8")

    if args.json:
        print(result.model_dump_json(indent=2))
    else:
        print(f"Fixture:  {result.fixture_id}")
        print(f"Status:   {result.status.value}")
        print(f"Policy:   {result.policy_source}")
        print(f"Steps:    {result.steps}/{budget.max_steps}")
        print(f"Retries:  {result.patch_attempts}/{budget.max_patch_retries}")
        print(f"Elapsed:  {result.elapsed_seconds:.2f}s")
        if result.reproduction is not None:
            print(f"FlakyChk: {result.reproduction.flaky_checks_passed} confirming run(s)")
        if result.abort_reason:
            print(f"Reason:   {result.abort_reason}")
        if result.retrieval_diagnostics:
            diag = result.retrieval_diagnostics
            extra = f", degraded={diag.degraded_reason}" if diag.degraded_reason else ""
            print(
                f"Retrieval: {diag.mode} (indexed={diag.indexed_chunks}, "
                f"skipped={diag.skipped_unchanged}, pruned={diag.pruned_chunks}{extra})"
            )
        if result.usage:
            print("LLM Calls:")
            for item in result.usage:
                print(
                    f"  - {item.task.value}: {item.provider}/{item.model} "
                    f"(attempts={item.attempts}, in={item.input_tokens}, out={item.output_tokens})"
                )
        if result.audit_verdict:
            verdict = result.audit_verdict
            if verdict.skipped:
                print(f"Audit:    SKIPPED ({verdict.skip_reason or 'unavailable'})")
            else:
                state_label = "APPROVED" if verdict.approved else "FLAGGED"
                print(
                    f"Audit:    {state_label} [{verdict.severity}] "
                    f"by {verdict.auditor_provider}/{verdict.auditor_model} "
                    f"({len(verdict.findings)} finding(s))"
                )
        if result.risk_assessment:
            risk = result.risk_assessment
            reasons_text = f" ({'; '.join(risk.reasons)})" if risk.reasons else ""
            print(f"Risk:     {risk.level.value}{reasons_text}")
        if result.proof_bundle:
            print(f"ProofSHA: {result.proof_bundle.bundle_sha256}")
        if result.final_diff:
            print("\nUnified Diff:")
            print(result.final_diff.rstrip())
        if result.verification:
            print("\nVerification Output:")
            print(result.verification.stdout.strip() or "(no stdout)")

    if result.status in {RunStatus.VERIFIED, RunStatus.READY_FOR_PR, RunStatus.PR_OPENED}:
        return 0
    if result.status == RunStatus.AWAITING_APPROVAL:
        return 3
    if result.status == RunStatus.FLAKY_TEST:
        return 4
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
