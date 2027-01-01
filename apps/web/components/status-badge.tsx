import type { RiskLevel, RunStatus } from "@/lib/types";

const STATUS_STYLES: Record<RunStatus, string> = {
  QUEUED: "border-sky-500/40 bg-sky-950/30 text-sky-300",
  RUNNING: "border-sky-500/50 bg-sky-950/40 text-sky-300",
  APPROVING: "border-sky-500/50 bg-sky-950/40 text-sky-300",
  VERIFIED: "border-emerald-500/40 bg-emerald-950/30 text-emerald-300",
  READY_FOR_PR: "border-emerald-500/50 bg-emerald-950/40 text-emerald-300",
  PR_OPENED: "border-emerald-500/60 bg-emerald-950/50 text-emerald-200",
  AWAITING_APPROVAL: "border-amber-500/60 bg-amber-950/40 text-amber-300",
  REJECTED: "border-red-500/50 bg-red-950/40 text-red-300",
  NO_FAILURE: "border-neutral-600 bg-neutral-900/60 text-neutral-300",
  DEDUPLICATED: "border-violet-500/50 bg-violet-950/30 text-violet-300",
  FLAKY_TEST: "border-orange-500/60 bg-orange-950/40 text-orange-300",
  REPRODUCTION_FAILED: "border-red-500/50 bg-red-950/30 text-red-300",
  PATCH_FAILED: "border-red-500/50 bg-red-950/30 text-red-300",
  MAX_RETRIES_EXCEEDED: "border-red-500/50 bg-red-950/30 text-red-300",
  BUDGET_EXCEEDED: "border-red-500/50 bg-red-950/30 text-red-300",
  FAILED: "border-red-500/60 bg-red-950/50 text-red-200",
};

const RISK_STYLES: Record<RiskLevel, string> = {
  LOW: "border-emerald-500/40 bg-emerald-950/30 text-emerald-300",
  HIGH: "border-amber-500/60 bg-amber-950/40 text-amber-300",
};

export function StatusBadge({ status }: { status: RunStatus }) {
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap border px-1.5 py-0.5 font-mono text-[10px] font-medium tracking-wider uppercase ${STATUS_STYLES[status]}`}
    >
      {status}
    </span>
  );
}

export function RiskBadge({ level }: { level: RiskLevel }) {
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap border px-1.5 py-0.5 font-mono text-[10px] font-medium tracking-wider uppercase ${RISK_STYLES[level]}`}
    >
      {level} RISK
    </span>
  );
}
