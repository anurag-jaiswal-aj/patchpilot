from __future__ import annotations

import json

import pytest

from agent.dedup import compute_failure_fingerprint, extract_failure_signature
from agent.graph import validate_patch_edits
from agent.languages import detect_language, get_language_adapter
from agent.schemas import (
    FailureReport,
    FileEdit,
    ProofBundle,
    TriageResult,
)
from integrations.proof_bundle import verify_proof_bundle
from retrieval.chunker import chunk_file, chunk_workspace


def test_detect_language_command_and_workspace_hints() -> None:
    assert detect_language({"src/app.py": "x=1"}) == "python"
    assert (
        detect_language({"package.json": json.dumps({"devDependencies": {"vitest": "^3.0.0"}})})
        == "node"
    )
    assert (
        detect_language(
            {"package.json": json.dumps({"devDependencies": {"jest": "^29.0.0"}})},
            ["pytest", "-q"],
        )
        == "python"
    )
    assert (
        detect_language({"src/app.py": "x=1"}, ["npx", "--no-install", "vitest", "run"]) == "node"
    )
    assert detect_language({"package.json": json.dumps({"name": "demo"})}) == "node"

    node_adapter = get_language_adapter("node")
    assert node_adapter.default_test_command(
        {"package.json": json.dumps({"devDependencies": {"vitest": "^3.0.0"}})}
    ) == ["npx", "--no-install", "vitest", "run"]
    assert node_adapter.default_test_command(
        {"package.json": json.dumps({"devDependencies": {"jest": "^29.0.0"}})}
    ) == ["npx", "--no-install", "jest", "--ci"]


def test_node_tamper_guards_block_tests_configs_and_lockfiles() -> None:
    ws = {
        "src/app.ts": "export const x = 1;\n",
        "src/app.test.ts": "test('a', () => {})\n",
        "src/app.spec.tsx": "test('b', () => {})\n",
        "src/__tests__/helper.ts": "test('c', () => {})\n",
        "tests/tiers.test.js": "test('d', () => {})\n",
        "package.json": "{}\n",
        "package-lock.json": "{}\n",
        "pnpm-lock.yaml": "",
        "yarn.lock": "",
        "tsconfig.json": "{}\n",
        "vitest.config.ts": "export default {}\n",
        "jest.config.cjs": "module.exports = {}\n",
        ".patchpilot.yml": "max_files_touched: 1\n",
    }
    for blocked in [k for k in ws if k != "src/app.ts"]:
        with pytest.raises(ValueError, match="Refusing to modify"):
            validate_patch_edits(
                [FileEdit(path=blocked, updated_content="tampered")],
                ws,
                language="node",
            )
    patched = validate_patch_edits(
        [FileEdit(path="src/app.ts", updated_content="export const x = 2;\n")],
        ws,
        language="node",
    )
    assert patched == {"src/app.ts": "export const x = 2;\n"}


def test_node_vitest_jest_failure_signature_and_matching() -> None:
    vitest_out = """
 FAIL  tests/tiers.test.ts > calculateTierQuote > applies growth tier at 10
 × calculateTierQuote > applies growth tier at 10 4ms
AssertionError: expected { tier: 'starter' } to deeply equal { tier: 'growth' }
    at tests/tiers.test.ts:15:35
"""
    triage = TriageResult(
        exception_type="AssertionError",
        error_message_snippet="expected starter",
        failing_test_id="tests/tiers.test.ts::applies growth tier at 10",
        suspected_files=["src/billing/tiers.ts"],
        summary="Boundary off by one",
    )
    report = FailureReport(
        fixture_id="ts_bug_01",
        raw_trace=vitest_out,
        test_command=["npx", "--no-install", "vitest", "run"],
    )
    node_adapter = get_language_adapter("node")
    assert node_adapter.build_repro_command(report, triage) == [
        "npx",
        "--no-install",
        "vitest",
        "run",
        "tests/tiers.test.ts",
    ]
    matched_exc, matched_test, _ = node_adapter.matches_failure_signature(
        vitest_out, triage, report
    )
    assert matched_exc is True
    assert matched_test is True

    sig = extract_failure_signature(triage, vitest_out, "", language="node")
    assert "file:tests/tiers.test.ts" in sig
    assert any("applies growth tier at 10" in item for item in sig)

    jest_out = """
  ● session expiration › expires at boundary

    expect(received).toBe(expected)
    Expected: true
    Received: false
      at Object.<anonymous> (src/auth/session.test.ts:12:30)
"""
    jest_sig = extract_failure_signature(None, jest_out, "", language="node")
    assert any("session expiration" in item for item in jest_sig)
    fp1 = compute_failure_fingerprint("org/ts-repo", ["npx", "vitest", "run"], jest_sig)
    fp2 = compute_failure_fingerprint(
        "https://github.com/Org/TS-Repo.git", ["npx", "vitest", "run"], jest_sig
    )
    assert fp1 == fp2


def test_js_ts_chunker_extracts_declarations_and_skips_vendor_dirs() -> None:
    ts_code = """import { z } from "zod";

export interface Quote {
  total: number;
}

export function calcTotal(price: number): number {
  return price * 2;
}

export class PricingEngine {
  run() {
    return 1;
  }
}

export const formatQuote = (q: Quote): string => {
  return String(q.total);
};
"""
    chunks = chunk_file("repo", "src/pricing.ts", ts_code)
    names = [c.symbol_name for c in chunks]
    assert names == ["<module>", "Quote", "calcTotal", "PricingEngine", "formatQuote"]
    assert chunks[0].chunk_kind == "module"
    assert chunks[2].chunk_kind == "function"
    assert chunks[3].chunk_kind == "class"

    ws_chunks = chunk_workspace(
        "repo",
        {
            "src/pricing.ts": ts_code,
            "node_modules/pkg/index.js": "export const bad = 1;\n",
            "dist/pricing.js": "export const built = 1;\n",
            ".next/server.js": "export const next = 1;\n",
            "coverage/report.js": "export const cov = 1;\n",
        },
    )
    assert {c.file_path for c in ws_chunks} == {"src/pricing.ts"}


def test_legacy_python_proof_bundle_without_language_still_verifies() -> None:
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
    bundle = ProofBundle.model_validate(legacy_payload)
    assert bundle.reproduction.language is None
    assert verify_proof_bundle(bundle) is True


def test_tsconfig_jsonc_paths_and_baseurl_import_resolution() -> None:
    from retrieval.import_graph import resolve_local_imports

    ws = {
        "tsconfig.json": """{
            // Line comment with URL https://example.com
            "compilerOptions": {
                "baseUrl": ".", /* block comment */
                "paths": {
                    "@/*": ["src/*"],
                    "~/lib/*": ["lib/*"],
                },
            }
        }""",
        "src/app.ts": (
            'import { fmt } from "@/utils/foo";\n'
            'import { helper } from "~/lib/bar.js";\n'
            'import { shared } from "src/shared";\n'
            'import { ok } from "./local";\n'
        ),
        "src/utils/foo.ts": "export const fmt = (s: string) => s;\n",
        "lib/bar.ts": "export const helper = () => 1;\n",
        "src/shared/index.ts": "export const shared = true;\n",
        "src/local.ts": "export const ok = true;\n",
    }
    resolved = resolve_local_imports("src/app.ts", ws["src/app.ts"], ws, "node")
    assert resolved == [
        "src/utils/foo.ts",
        "lib/bar.ts",
        "src/shared/index.ts",
        "src/local.ts",
    ]


def test_node_builtin_test_runner_detection_validation_and_signatures() -> None:
    from agent.languages import validate_node_test_command

    pkg = json.dumps({"name": "pure-node", "scripts": {"test": "node --test"}})
    assert detect_language({"package.json": pkg}) == "node"
    assert get_language_adapter("node").default_test_command({"package.json": pkg}) == [
        "node",
        "--test",
    ]
    assert validate_node_test_command(["node", "--test", "tests/calc.test.js"]) == [
        "node",
        "--test",
        "tests/calc.test.js",
    ]
    for bad in (
        ["node", "-e", "process.exit(0)"],
        ["node", "--eval", "console.log(1)"],
        ["node", "-p", "1+1"],
        ["node", "--test", "--require", "evil.js"],
        ["node", "--test", "../escape.test.js"],
        ["node", "--test", "a.test.js; rm -rf /"],
    ):
        with pytest.raises(ValueError):
            validate_node_test_command(bad)

    node_out = """
✖ adds two numbers cleanly (2.4ms)
  AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:
  1 !== 2
    at TestContext.<anonymous> (/workspace/tests/calc.test.js:6:10)
not ok 1 - adds two numbers cleanly
"""
    triage = TriageResult(
        exception_type="AssertionError",
        error_message_snippet="1 !== 2",
        failing_test_id="tests/calc.test.js::adds two numbers cleanly",
        suspected_files=["src/calc.js"],
        summary="Off by one",
    )
    report = FailureReport(
        fixture_id="node_tap",
        raw_trace=node_out,
        test_command=["node", "--test"],
    )
    adapter = get_language_adapter("node")
    assert adapter.build_repro_command(report, triage) == [
        "node",
        "--test",
        "tests/calc.test.js",
    ]
    matched_exc, matched_test, _ = adapter.matches_failure_signature(node_out, triage, report)
    assert matched_exc is True
    assert matched_test is True
    sig = extract_failure_signature(triage, node_out, "", language="node")
    assert any("adds two numbers cleanly" in item for item in sig)


def test_validate_test_command_preserves_sequence_token_quoting_and_blocks_injection() -> None:
    from agent.languages import validate_test_command

    seq_cmd = validate_test_command(["pytest", "-q", "-k", "not foo and not bar"])
    assert seq_cmd == ["pytest", "-q", "-k", "not foo and not bar"]

    str_cmd = validate_test_command('pytest -q -k "not foo and not bar"')
    assert str_cmd == ["pytest", "-q", "-k", "not foo and not bar"]

    for bad in (
        ["pytest", "-q", "-k", "not foo; rm -rf /"],
        ["pytest", "-q", "-k", "not foo | cat /etc/passwd"],
        ["pytest", "-q", "-k", ""],
        ["node", "-e", "process.exit(0)"],
    ):
        with pytest.raises(ValueError):
            validate_test_command(bad)


def test_validate_pytest_ignore_flag_allows_safe_paths_and_blocks_traversal() -> None:
    from agent.languages import validate_test_command

    assert validate_test_command("pytest -q --ignore=tests/integration tests") == [
        "pytest",
        "-q",
        "--ignore=tests/integration",
        "tests",
    ]
    assert validate_test_command(["pytest", "-q", "--ignore", "tests/integration", "tests"]) == [
        "pytest",
        "-q",
        "--ignore",
        "tests/integration",
        "tests",
    ]
    for bad in (
        "pytest -q --ignore=../../etc tests",
        "pytest -q --ignore=/etc/passwd tests",
        "pytest -q --ignore=~/secrets tests",
        "pytest -q --ignore=foo;rm tests",
        ["pytest", "-q", "--ignore"],
    ):
        with pytest.raises(ValueError):
            validate_test_command(bad)
