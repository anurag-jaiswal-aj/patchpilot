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
        ],
        patched_files: {
          "src/billing.py":
            "discounted_subtotal = max(0, after_pct - coupon_cents)\nshipping = 0 if discounted_subtotal >= free_shipping_min_cents else shipping_cents\nreturn discounted_subtotal + shipping\n",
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
          payload_json: { node: "risk_gate", step: 6 },
          created_at: "2026-12-31T18:16:56.846Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 13,
          event_type: "risk_gate.evaluated",
          payload_json: {
            node: "risk_gate",
            step: 6,
            level: "LOW",
            status: "READY_FOR_PR",
            reasons: [],
            lines_added: 3,
            lines_deleted: 3,
            files_touched: ["src/billing.py"],
          },
          created_at: "2026-12-31T18:16:56.856Z",
        },
        {
          run_id: "3f7c4e520550445f994c0b7f5754e3da",
          seq: 14,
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
          seq: 15,
          event_type: "run.completed",
          payload_json: {
            status: "READY_FOR_PR",
            steps: 6,
            patch_attempts: 1,
            elapsed_seconds: 103.436,
            risk_level: "LOW",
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
        risk_reasons: ["Touches auth/security file(s): src/auth/tokens.py"],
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
        ],
        patched_files: {
          "src/auth/tokens.py": "return now >= issued_at + ttl_seconds\n",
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
          payload_json: { node: "risk_gate", step: 6 },
          created_at: "2026-12-31T18:20:09.130Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 13,
          event_type: "risk_gate.evaluated",
          payload_json: {
            node: "risk_gate",
            step: 6,
            level: "HIGH",
            status: "AWAITING_APPROVAL",
            reasons: ["Touches auth/security file(s): src/auth/tokens.py"],
            lines_added: 1,
            lines_deleted: 1,
            files_touched: ["src/auth/tokens.py"],
          },
          created_at: "2026-12-31T18:20:09.440Z",
        },
        {
          run_id: "demoauth99a1b2c3d4e5f60718293a4b",
          seq: 14,
          event_type: "run.completed",
          payload_json: {
            status: "AWAITING_APPROVAL",
            steps: 6,
            patch_attempts: 1,
            elapsed_seconds: 7.34,
            risk_level: "HIGH",
            pr_url: null,
          },
          created_at: "2026-12-31T18:20:09.450Z",
        },
      ],
    },
  ];
}
