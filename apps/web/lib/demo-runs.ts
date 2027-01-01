import type { DemoRunSnapshot } from "./types";

const LOW_RISK_DIFF = `--- a/src/billing.py
+++ b/src/billing.py
@@ -30,6 +30,6 @@
         raise ValueError("discount_pct must be between 0 and 100")
 
     after_pct = subtotal_cents - (subtotal_cents * discount_pct) // 100
-    discounted_subtotal = after_pct - coupon_cents
-    shipping = 0 if subtotal_cents > free_shipping_min_cents else shipping_cents
-    return max(0, discounted_subtotal + shipping)
+    discounted_subtotal = max(0, after_pct - coupon_cents)
+    shipping = 0 if discounted_subtotal >= free_shipping_min_cents else shipping_cents
+    return discounted_subtotal + shipping
`;

const HIGH_RISK_DIFF = `--- a/src/auth/tokens.py
+++ b/src/auth/tokens.py
@@ -8,7 +8,7 @@
     """
     if ttl_seconds < 0:
         raise ValueError("ttl_seconds must be non-negative")
-    return now > issued_at + ttl_seconds
+    return now >= issued_at + ttl_seconds
 
 
 def is_token_active(issued_at: int, ttl_seconds: int, now: int) -> bool:
`;

export function createDemoRuns(): DemoRunSnapshot[] {
  return [
    {
      run: {
        id: "3f7c4e520550445f994c0b7f5754e3da",
        status: "READY_FOR_PR",
        fixture_id: "sample_bug_01",
        repo_url: null,
        risk_level: "LOW",
        risk_reasons: [],
        final_diff: LOW_RISK_DIFF,
        pr_url: null,
        reviewer_note: null,
        abort_reason: null,
        usage_json: [
          {
            task: "triage",
            provider: "gemini",
            model: "gemini-3.5-flash-lite",
            attempts: 1,
            input_tokens: 363,
            output_tokens: 133,
            latency_seconds: 1.72,
          },
          {
            task: "patch",
            provider: "gemini",
            model: "gemini-3.5-flash-lite",
            attempts: 1,
            input_tokens: 1322,
            output_tokens: 487,
            latency_seconds: 3.14,
          },
          {
            task: "audit",
            provider: "groq",
            model: "openai/gpt-oss-120b",
            attempts: 1,
            input_tokens: 412,
            output_tokens: 94,
            latency_seconds: 0.56,
          },
        ],
        patched_files: {
          "src/billing.py":
            "discounted_subtotal = max(0, after_pct - coupon_cents)\nshipping = 0 if discounted_subtotal >= free_shipping_min_cents else shipping_cents\nreturn discounted_subtotal + shipping\n",
        },
        proof_bundle_json: {
          bundle_version: "1.0",
          bundle_sha256: "16893aa9027f58a728856c3ab511525f04edd88ec56534bbc758fb892b77584b",
          reproduction: {
            command: [
              "pytest",
              "-q",
              "tests/test_billing.py::test_free_shipping_uses_discounted_subtotal_and_floors_coupon",
            ],
            exit_code: 1,
            matched_exception: true,
            sandbox_provider: "docker",
            network_disabled: true,
            flaky_checks_passed: 1,
          },
          verification: {
            command: ["pytest", "-q"],
            exit_code: 0,
            diff_sha256: "b9a04d5e2d0f7b31cbc3b3f21f8d53ec65e2a19c8e3d2ab586a1735573b69151",
            files_touched: ["src/billing.py"],
            lines_added: 3,
            lines_deleted: 3,
          },
          policy: {
            source: "defaults",
            policy_sha256: "2804a3035b3c020bc32c41ef48403088fdb9d7ee92524164097ac93b4e3bea3c",
            risk_level: "LOW",
            risk_reasons: [],
          },
          audit: {
            approved: true,
            severity: "LOW",
            findings: [],
            auditor_provider: "groq",
            auditor_model: "openai/gpt-oss-120b",
            skipped: false,
            skip_reason: null,
          },
          budget: {
            steps_used: 7,
            max_steps: 11,
            patch_attempts: 1,
            elapsed_seconds: 5.42,
            total_input_tokens: 2097,
            total_output_tokens: 714,
            estimated_cost_usd: 0.000535,
          },
        },
        created_at: "2026-12-31T18:15:13.421Z",
        updated_at: "2026-12-31T18:16:56.891Z",
      },
      events: [
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 1,
          event_type: "run.started",
          payload_json: { fixture: "sample_bug_01" },
          created_at: "2026-12-31T18:15:13.421Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 2,
          event_type: "node.started",
          payload_json: { node: "ingest", step: 1 },
          created_at: "2026-12-31T18:15:13.434Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 3,
          event_type: "node.completed",
          payload_json: {
            ok: true,
            node: "ingest",
            step: 1,
            exception_type: "AssertionError",
            failing_test_id:
              "tests/test_billing.py::test_free_shipping_uses_discounted_subtotal_and_floors_coupon",
          },
          created_at: "2026-12-31T18:15:15.163Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 4,
          event_type: "node.started",
          payload_json: { node: "retrieve", step: 2 },
          created_at: "2026-12-31T18:15:15.174Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 5,
          event_type: "node.completed",
          payload_json: {
            ok: true,
            mode: "bm25_fallback",
            node: "retrieve",
            step: 2,
            files: ["tests/test_billing.py", "src/billing.py"],
          },
          created_at: "2026-12-31T18:15:15.183Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 6,
          event_type: "node.started",
          payload_json: { node: "reproduce", step: 3 },
          created_at: "2026-12-31T18:15:15.191Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 7,
          event_type: "node.completed",
          payload_json: { node: "reproduce", step: 3, exit_code: 1, reproduced: true },
          created_at: "2026-12-31T18:15:15.535Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 8,
          event_type: "node.started",
          payload_json: { node: "patch", step: 4, attempt: 1 },
          created_at: "2026-12-31T18:15:15.545Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 9,
          event_type: "node.completed",
          payload_json: {
            ok: true,
            node: "patch",
            step: 4,
            files: ["src/billing.py"],
            attempt: 1,
            rationale:
              "Floor discounted subtotal before checking shipping eligibility using >= threshold.",
          },
          created_at: "2026-12-31T18:16:56.284Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 10,
          event_type: "node.started",
          payload_json: { node: "verify", step: 5 },
          created_at: "2026-12-31T18:16:56.307Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 11,
          event_type: "node.completed",
          payload_json: { node: "verify", step: 5, passed: true, exit_code: 0, timed_out: false },
          created_at: "2026-12-31T18:16:56.835Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 12,
          event_type: "node.started",
          payload_json: { node: "audit", step: 6 },
          created_at: "2026-12-31T18:16:56.840Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 13,
          event_type: "node.completed",
          payload_json: {
            node: "audit",
            step: 6,
            ok: true,
            approved: true,
            severity: "LOW",
            auditor_provider: "groq",
            auditor_model: "openai/gpt-oss-120b",
            skipped: false,
            findings_count: 0,
          },
          created_at: "2026-12-31T18:16:56.844Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 14,
          event_type: "node.started",
          payload_json: { node: "risk_gate", step: 7 },
          created_at: "2026-12-31T18:16:56.846Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 15,
          event_type: "risk_gate.evaluated",
          payload_json: {
            node: "risk_gate",
            step: 7,
            level: "LOW",
            status: "READY_FOR_PR",
            reasons: [],
            lines_added: 3,
            lines_deleted: 3,
            files_touched: ["src/billing.py"],
            policy_source: "defaults",
            audit_severity: "LOW",
            proof_bundle_sha256:
              "16893aa9027f58a728856c3ab511525f04edd88ec56534bbc758fb892b77584b",
          },
          created_at: "2026-12-31T18:16:56.856Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 16,
          event_type: "pr.dry_run",
          payload_json: {
            title: "fix(sample_bug_01): automated remediation [3f7c4e52]",
            branch: "patchpilot/3f7c4e52",
            dry_run: true,
            reason: "GITHUB_TOKEN or repo_url not configured",
          },
          created_at: "2026-12-31T18:16:56.880Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 17,
          event_type: "run.completed",
          payload_json: {
            status: "READY_FOR_PR",
            steps: 7,
            patch_attempts: 1,
            elapsed_seconds: 5.42,
            risk_level: "LOW",
            audit_severity: "LOW",
            proof_bundle_sha256:
              "16893aa9027f58a728856c3ab511525f04edd88ec56534bbc758fb892b77584b",
            pr_url: null,
          },
          created_at: "2026-12-31T18:16:56.891Z",
        },
      ],
    },
    {
      run: {
        id: "demoauth99a1b2c3d4e5f60718293a4b",
        status: "AWAITING_APPROVAL",
        fixture_id: "sample_bug_03",
        repo_url: "https://github.com/patchpilot-demo/auth-service",
        risk_level: "HIGH",
        risk_reasons: [
          "Touches auth/security file(s): src/auth/tokens.py",
          "Cross-model auditor (groq/openai/gpt-oss-120b): Changes token expiry boundary condition (> to >=); verify downstream session cache skew tolerance.",
        ],
        final_diff: HIGH_RISK_DIFF,
        pr_url: null,
        reviewer_note: null,
        abort_reason: null,
        usage_json: [
          {
            task: "triage",
            provider: "gemini",
            model: "gemini-3.5-flash-lite",
            attempts: 1,
            input_tokens: 318,
            output_tokens: 112,
            latency_seconds: 1.04,
          },
          {
            task: "patch",
            provider: "gemini",
            model: "gemini-3.8-flash",
            attempts: 1,
            input_tokens: 942,
            output_tokens: 248,
            latency_seconds: 4.18,
          },
          {
            task: "audit",
            provider: "groq",
            model: "openai/gpt-oss-120b",
            attempts: 1,
            input_tokens: 389,
            output_tokens: 126,
            latency_seconds: 0.64,
          },
        ],
        patched_files: {
          "src/auth/tokens.py": "return now >= issued_at + ttl_seconds\n",
        },
        proof_bundle_json: {
          bundle_version: "1.0",
          bundle_sha256: "12a3799348e3bd2bb6bcaf140b5ade721bf67f5b62e18e63c844cb4fdbfca172",
          reproduction: {
            command: [
              "pytest",
              "-q",
              "tests/test_tokens.py::test_token_expires_at_exact_ttl_boundary",
            ],
            exit_code: 1,
            matched_exception: true,
            sandbox_provider: "docker",
            network_disabled: true,
            flaky_checks_passed: 2,
          },
          verification: {
            command: ["pytest", "-q"],
            exit_code: 0,
            diff_sha256: "2c5ca24be522b6b45cae901e184a8d21c0e61d41574f962e01296c5d303f9345",
            files_touched: ["src/auth/tokens.py"],
            lines_added: 1,
            lines_deleted: 1,
          },
          policy: {
            source: ".patchpilot.yml",
            policy_sha256: "b59252e816cc3ae964cc930a5ee61e772303b7a6126a1724a3d3ea88e10c0d53",
            risk_level: "HIGH",
            risk_reasons: [
              "Touches auth/security file(s): src/auth/tokens.py",
              "Cross-model auditor (groq/openai/gpt-oss-120b): Changes token expiry boundary condition (> to >=); verify downstream session cache skew tolerance.",
            ],
          },
          audit: {
            approved: false,
            severity: "HIGH",
            findings: [
              "Changes token expiry boundary condition (> to >=); verify downstream session cache skew tolerance.",
            ],
            auditor_provider: "groq",
            auditor_model: "openai/gpt-oss-120b",
            skipped: false,
            skip_reason: null,
          },
          budget: {
            steps_used: 7,
            max_steps: 11,
            patch_attempts: 1,
            elapsed_seconds: 7.98,
            total_input_tokens: 1649,
            total_output_tokens: 486,
            estimated_cost_usd: 0.001113,
          },
        },
        created_at: "2026-12-31T18:20:02.110Z",
        updated_at: "2026-12-31T18:20:09.450Z",
      },
      events: [
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 1,
          event_type: "run.started",
          payload_json: { fixture: "sample_bug_03" },
          created_at: "2026-12-31T18:20:02.110Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 2,
          event_type: "node.started",
          payload_json: { node: "ingest", step: 1 },
          created_at: "2026-12-31T18:20:02.120Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 3,
          event_type: "node.completed",
          payload_json: {
            ok: true,
            node: "ingest",
            step: 1,
            exception_type: "AssertionError",
            failing_test_id: "tests/test_tokens.py::test_token_expires_at_exact_ttl_boundary",
          },
          created_at: "2026-12-31T18:20:03.160Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 4,
          event_type: "node.started",
          payload_json: { node: "retrieve", step: 2 },
          created_at: "2026-12-31T18:20:03.170Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 5,
          event_type: "node.completed",
          payload_json: {
            ok: true,
            mode: "hybrid_pgvector",
            node: "retrieve",
            step: 2,
            files: ["src/auth/tokens.py", "tests/test_tokens.py"],
          },
          created_at: "2026-12-31T18:20:03.420Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 6,
          event_type: "node.started",
          payload_json: { node: "reproduce", step: 3 },
          created_at: "2026-12-31T18:20:03.430Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 7,
          event_type: "node.completed",
          payload_json: { node: "reproduce", step: 3, exit_code: 1, reproduced: true },
          created_at: "2026-12-31T18:20:04.010Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 8,
          event_type: "node.started",
          payload_json: { node: "patch", step: 4, attempt: 1 },
          created_at: "2026-12-31T18:20:04.020Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 9,
          event_type: "node.completed",
          payload_json: {
            ok: true,
            node: "patch",
            step: 4,
            files: ["src/auth/tokens.py"],
            attempt: 1,
            rationale: "Change strict > expiry check to >= so tokens expire at exact TTL.",
          },
          created_at: "2026-12-31T18:20:08.200Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 10,
          event_type: "node.started",
          payload_json: { node: "verify", step: 5 },
          created_at: "2026-12-31T18:20:08.210Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 11,
          event_type: "node.completed",
          payload_json: { node: "verify", step: 5, passed: true, exit_code: 0, timed_out: false },
          created_at: "2026-12-31T18:20:09.120Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 12,
          event_type: "node.started",
          payload_json: { node: "audit", step: 6 },
          created_at: "2026-12-31T18:20:09.124Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 13,
          event_type: "node.completed",
          payload_json: {
            node: "audit",
            step: 6,
            ok: true,
            approved: false,
            severity: "HIGH",
            auditor_provider: "groq",
            auditor_model: "openai/gpt-oss-120b",
            skipped: false,
            findings_count: 1,
          },
          created_at: "2026-12-31T18:20:09.420Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 14,
          event_type: "node.started",
          payload_json: { node: "risk_gate", step: 7 },
          created_at: "2026-12-31T18:20:09.430Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 15,
          event_type: "risk_gate.evaluated",
          payload_json: {
            node: "risk_gate",
            step: 7,
            level: "HIGH",
            status: "AWAITING_APPROVAL",
            reasons: [
              "Touches auth/security file(s): src/auth/tokens.py",
              "Cross-model auditor (groq/openai/gpt-oss-120b): Changes token expiry boundary condition (> to >=); verify downstream session cache skew tolerance.",
            ],
            lines_added: 1,
            lines_deleted: 1,
            files_touched: ["src/auth/tokens.py"],
            policy_source: ".patchpilot.yml",
            audit_severity: "HIGH",
            proof_bundle_sha256:
              "12a3799348e3bd2bb6bcaf140b5ade721bf67f5b62e18e63c844cb4fdbfca172",
          },
          created_at: "2026-12-31T18:20:09.440Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 16,
          event_type: "run.completed",
          payload_json: {
            status: "AWAITING_APPROVAL",
            steps: 7,
            patch_attempts: 1,
            elapsed_seconds: 7.98,
            risk_level: "HIGH",
            audit_severity: "HIGH",
            proof_bundle_sha256:
              "12a3799348e3bd2bb6bcaf140b5ade721bf67f5b62e18e63c844cb4fdbfca172",
            pr_url: null,
          },
          created_at: "2026-12-31T18:20:09.450Z",
        },
      ],
    },
  ];
}
