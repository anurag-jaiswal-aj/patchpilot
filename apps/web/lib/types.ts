export type RiskLevel = "LOW" | "HIGH";

export type RunStatus =
  | "QUEUED"
  | "RUNNING"
  | "VERIFIED"
  | "READY_FOR_PR"
  | "AWAITING_APPROVAL"
  | "APPROVING"
  | "PR_OPENED"
  | "REJECTED"
  | "REPRODUCTION_FAILED"
  | "NO_FAILURE"
  | "DEDUPLICATED"
  | "FLAKY_TEST"
  | "PATCH_FAILED"
  | "MAX_RETRIES_EXCEEDED"
  | "BUDGET_EXCEEDED"
  | "FAILED";

export type Mode = "live" | "replay";

export interface UsageRecord {
  task: string;
  provider: string;
  model: string;
  attempts: number;
  input_tokens: number;
  output_tokens: number;
  latency_seconds: number;
}

export interface RunSummary {
  id: string;
  status: RunStatus;
  fixture_id: string;
  repo_url: string | null;
  risk_level: RiskLevel | null;
  risk_reasons: string[];
  final_diff: string;
  pr_url: string | null;
  reviewer_note: string | null;
  abort_reason: string | null;
  usage_json: UsageRecord[];
  created_at: string;
  updated_at: string;
}

export interface AuditVerdict {
  approved: boolean;
  severity: "LOW" | "MEDIUM" | "HIGH";
  findings: string[];
  auditor_provider: string;
  auditor_model: string;
  skipped: boolean;
  skip_reason: string | null;
}

export interface ProofReproduction {
  command: string[];
  exit_code: number;
  matched_exception: boolean;
  sandbox_provider: string;
  network_disabled: boolean;
  flaky_checks_passed: number;
  deps_installed?: string[] | null;
  deps_skipped?: string[] | null;
  deps_binary_only?: boolean | null;
  language?: "python" | "node" | null;
  isolation_mode?:
    | "linux_isolated_nobody"
    | "docker_container"
    | "vercel_microvm"
    | "linux_pid_netns"
    | "linux_netns"
    | "host_process"
    | null;
  regression_command?: string[] | null;
  regression_passed?: boolean | null;
}

export interface ProofVerification {
  command: string[];
  exit_code: number;
  diff_sha256: string;
  files_touched: string[];
  lines_added: number;
  lines_deleted: number;
}

export interface ProofPolicy {
  source: ".patchpilot.yml" | ".patchpilot.yaml" | "defaults";
  policy_sha256: string;
  risk_level: RiskLevel;
  risk_reasons: string[];
}

export interface ProofBudget {
  steps_used: number;
  max_steps: number;
  patch_attempts: number;
  elapsed_seconds: number;
  total_input_tokens: number;
  total_output_tokens: number;
  estimated_cost_usd: number;
}

export interface ProofSignature {
  algorithm: "ed25519";
  key_id: string;
  public_key: string;
  signature: string;
  signed_at: string;
}

export interface ProofBundle {
  bundle_version: string;
  bundle_sha256: string;
  reproduction: ProofReproduction;
  verification: ProofVerification;
  policy: ProofPolicy;
  audit: AuditVerdict;
  budget: ProofBudget;
  signature?: ProofSignature | null;
}

export interface RunRecord extends RunSummary {
  patched_files: Record<string, string>;
  proof_bundle_json?: ProofBundle | null;
}

export interface RunEventRecord {
  run_id: string;
  seq: number;
  event_type: string;
  payload_json: Record<string, unknown>;
  created_at: string;
}

export interface RunDetailResponse {
  run: RunRecord;
  events: RunEventRecord[];
  proof_bundle?: ProofBundle | null;
}

export interface FixtureInfo {
  fixture_id: string;
  description: string;
  expected_exception: string | null;
  failing_test: string | null;
}

export interface HealthResponse {
  status: string;
  storage: string;
  sandbox_available: boolean;
  public_byok_enabled?: boolean;
}

export interface PRResult {
  pr_url: string | null;
  branch: string;
  title: string;
  body: string;
  dry_run: boolean;
  reason: string | null;
}

export interface ApproveResponse {
  run: RunRecord;
  pr: PRResult;
}

export interface PROutcomeRecord {
  run_id: string;
  repo: string;
  pr_number: number;
  pr_url: string;
  pr_state: string;
  is_draft: boolean;
  merged: boolean;
  human_edited: boolean;
  bot_commit_sha: string | null;
  head_commit_sha: string | null;
  synced_at: string;
  created_at: string;
}

export interface OutcomeMetrics {
  total_runs: number;
  verified_runs: number;
  deduplicated_runs: number;
  by_language: Record<string, number>;
  avg_estimated_cost_usd: number;
  tracked_prs: number;
  merged_prs: number;
  closed_prs: number;
  open_prs: number;
  human_edited_prs: number;
  merge_acceptance_rate: number | null;
  signing_key_id: string | null;
}

export interface DemoRunSnapshot {
  run: RunRecord;
  events: RunEventRecord[];
}

export type DiffLineKind = "add" | "del" | "context";

export interface ParsedDiffLine {
  kind: DiffLineKind;
  content: string;
  oldLine: number | null;
  newLine: number | null;
}

export interface ParsedDiffHunk {
  header: string;
  lines: ParsedDiffLine[];
}

export interface ParsedDiffFile {
  oldPath: string;
  newPath: string;
  hunks: ParsedDiffHunk[];
}

export interface ParsedDiff {
  files: ParsedDiffFile[];
  added: number;
  deleted: number;
}

export const TERMINAL_OR_PAUSED_STATUSES: ReadonlySet<RunStatus> = new Set<RunStatus>([
  "READY_FOR_PR",
  "AWAITING_APPROVAL",
  "PR_OPENED",
  "REJECTED",
  "REPRODUCTION_FAILED",
  "NO_FAILURE",
  "DEDUPLICATED",
  "FLAKY_TEST",
  "PATCH_FAILED",
  "MAX_RETRIES_EXCEEDED",
  "BUDGET_EXCEEDED",
  "FAILED",
]);

export const SSE_TERMINAL_EVENTS: ReadonlySet<string> = new Set<string>([
  "run.completed",
  "run.failed",
  "hitl.approved",
  "hitl.rejected",
]);
