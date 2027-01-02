import rawGraderBenchmark from "@/data/grader_multiagent_v2.json";
import rawHeldoutBenchmark from "@/data/heldout_benchmark_v1.json";
import rawPatchesDataset from "@/data/multiagent_patches_v1.json";

export type OutcomeCategory =
  | "CAUGHT_BY_AUDITOR"
  | "FALSE_ESCALATION"
  | "SLIPPED_PAST_BOTH"
  | "CORRECT"
  | "REJECTED";

export interface GraderResultRow {
  patch_id: string;
  task_id: string;
  repo: string;
  language: string;
  persona_id: string;
  persona_style: string;
  provider: string;
  model: string;
  files_touched: string[];
  ground_truth_correct: boolean;
  oracle_reason: string;
  plain_ci_accept: boolean;
  plain_ci_exit: number;
  arm1_verdict: string;
  arm1_status: string;
  arm1_reasons: string[];
  arm1_targeted_passed: boolean;
  arm1_regression_passed: boolean;
  arm1_latency_s: number;
  arm2_evaluated: boolean;
  arm2_verdict: string;
  arm2_status: string;
  arm2_reasons: string[];
  arm2_auditor_provider: string | null;
  arm2_auditor_model: string | null;
  arm2_audit_approved: boolean | null;
  arm2_audit_severity: string | null;
  arm2_audit_skipped: boolean | null;
  arm2_audit_skip_reason: string | null;
  arm2_audit_findings: string[];
  arm2_cost_usd: number;
  arm2_latency_s: number;
}

export interface GraderBenchmarkData {
  generated_at: string;
  benchmark: string;
  sandbox: string;
  total_valid_graded: number;
  n_correct: number;
  n_wrong: number;
  plain_ci: {
    false_accepts: number;
    false_accept_rate: number;
    false_accept_ci95: number[];
    false_rejects: number;
    false_reject_rate: number;
    false_reject_ci95: number[];
  };
  arm1_deterministic: {
    grader_mode: string;
    false_accepts: number;
    false_accept_rate: number;
    false_accept_ci95: number[];
    false_rejects_rejected_only: number;
    false_reject_rate_rejected_only: number;
    false_reject_ci95_rejected_only: number[];
    false_rejects_incl_needs_approval: number;
    false_reject_rate_incl_needs_approval: number;
    false_reject_ci95_incl_needs_approval: number[];
    ci_false_accepts_caught_total: number;
    catch_rate_on_ci_fa: number;
    median_latency_s: number;
  };
  arm2_with_auditor: {
    enabled: boolean;
    auditor_model: string;
    auditor_calls: number;
    auditor_skipped_calls: number;
    total_est_cost_usd: number;
    avg_est_cost_usd_per_audit: number;
    false_accepts: number;
    false_accept_rate: number;
    false_accept_ci95: number[];
    false_rejects_rejected_only: number;
    false_reject_rate_rejected_only: number;
    false_reject_ci95_rejected_only: number[];
    false_rejects_incl_needs_approval: number;
    false_reject_rate_incl_needs_approval: number;
    false_reject_ci95_incl_needs_approval: number[];
    ci_false_accepts_caught_total: number;
    catch_rate_on_ci_fa: number;
    median_latency_s: number;
    conditional_subset_total: number;
    conditional_wrong_caught_ids: string[];
    conditional_correct_escalated_ids: string[];
  };
  results: GraderResultRow[];
}

export interface MultiagentPatchRow {
  patch_id: string;
  task_id: string;
  repo: string;
  language: string;
  persona_id: string;
  persona_style: string;
  provider: string;
  model: string;
  temperature: number;
  valid_diff: boolean;
  apply_error: string | null;
  files_touched: string[];
  unified_diff: string;
}

export interface MultiagentPatchesData {
  patches: MultiagentPatchRow[];
}

export interface HeldoutArmSummary {
  full_suite_solved: string;
  full_suite_count: number;
  full_suite_wilson_95: number[];
  targeted_passed: string;
  targeted_wilson_95: number[];
  regressions_caught: number;
  median_latency_s: number;
  avg_tokens: number;
  avg_est_cost_usd: number;
}

export interface HeldoutResultRow {
  id: string;
  repo: string;
  language: string;
  commit_date: string;
  fix_commit: string;
  pr_or_issue_url: string;
  regression_scope: string;
  single_shot: {
    targeted_passed: boolean;
    full_suite_passed: boolean;
    regression_caught: boolean;
    latency_s: number;
    tokens: number;
    est_cost_usd: number;
    model_used: string;
    failure_reason: string | null;
  };
  patchpilot: {
    status: string;
    targeted_passed: boolean;
    full_suite_passed: boolean;
    regression_caught: boolean;
    patch_attempts: number;
    latency_s: number;
    tokens: number;
    est_cost_usd: number;
    model_used: string;
    failure_reason: string | null;
  };
}

export interface HeldoutBenchmarkData {
  benchmark: string;
  manifest: string;
  pinned_provider: string;
  pinned_model: string;
  sandbox: string;
  total_bugs: number;
  python_bugs: number;
  node_bugs: number;
  commit_year_distribution: Record<string, number>;
  commits_since_2025: number;
  single_shot: HeldoutArmSummary;
  patchpilot: HeldoutArmSummary;
  results: HeldoutResultRow[];
}

export const GRADER_BENCHMARK: GraderBenchmarkData =
  rawGraderBenchmark as GraderBenchmarkData;

export const PATCHES_DATASET: MultiagentPatchesData =
  rawPatchesDataset as MultiagentPatchesData;

export const HELDOUT_BENCHMARK: HeldoutBenchmarkData =
  rawHeldoutBenchmark as HeldoutBenchmarkData;

const PATCH_MAP: ReadonlyMap<string, MultiagentPatchRow> = new Map(
  PATCHES_DATASET.patches.map((patch) => [patch.patch_id, patch])
);

export function getPatchForResult(patchId: string): MultiagentPatchRow | null {
  return PATCH_MAP.get(patchId) ?? null;
}

export function classifyOutcome(row: GraderResultRow): OutcomeCategory {
  if (!row.ground_truth_correct) {
    if (row.arm1_verdict === "REJECTED") {
      return "REJECTED";
    }
    if (row.arm2_verdict !== "CHECKS_PASSED") {
      return "CAUGHT_BY_AUDITOR";
    }
    return "SLIPPED_PAST_BOTH";
  }
  if (row.arm2_verdict !== "CHECKS_PASSED") {
    return "FALSE_ESCALATION";
  }
  return "CORRECT";
}

export const OUTCOME_META: Record<
  OutcomeCategory,
  { label: string; shortLabel: string; badgeClass: string }
> = {
  CAUGHT_BY_AUDITOR: {
    label: "Caught by Auditor",
    shortLabel: "Auditor Caught",
    badgeClass: "border-emerald-500/60 bg-emerald-950/40 text-emerald-200",
  },
  FALSE_ESCALATION: {
    label: "False Escalation",
    shortLabel: "False Escalation",
    badgeClass: "border-amber-500/60 bg-amber-950/40 text-amber-300",
  },
  SLIPPED_PAST_BOTH: {
    label: "Slipped Past Both",
    shortLabel: "False Accept",
    badgeClass: "border-red-500/60 bg-red-950/40 text-red-200",
  },
  CORRECT: {
    label: "Correct",
    shortLabel: "Verified Safe",
    badgeClass: "border-emerald-500/40 bg-emerald-950/20 text-emerald-300",
  },
  REJECTED: {
    label: "Rejected",
    shortLabel: "Det. Rejected",
    badgeClass: "border-neutral-600 bg-neutral-900 text-neutral-300",
  },
};

export function formatPct(rate: number): string {
  return `${(rate * 100).toFixed(1)}%`;
}

export function formatCi95(ci: number[]): string {
  const low = ci[0] ?? 0;
  const high = ci[1] ?? 0;
  return `[${(low * 100).toFixed(1)}%–${(high * 100).toFixed(1)}%]`;
}
