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

export interface RunRecord extends RunSummary {
  patched_files: Record<string, string>;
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
