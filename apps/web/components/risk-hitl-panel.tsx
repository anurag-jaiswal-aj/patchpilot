"use client";

import { AlertTriangle, Check, ExternalLink, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { useState } from "react";
import { parseUnifiedDiff } from "@/lib/diff";
import type { Mode, RunRecord } from "@/lib/types";
import { RiskBadge } from "./status-badge";

interface RiskHitlPanelProps {
  mode: Mode;
  run: RunRecord;
  showRiskAssessment: boolean;
  showHitlActions: boolean;
  decisionInFlight: boolean;
  decisionError: string | null;
  onApprove: (note: string) => void;
  onReject: (note: string) => void;
}

export function RiskHitlPanel({
  mode,
  run,
  showRiskAssessment,
  showHitlActions,
  decisionInFlight,
  decisionError,
  onApprove,
  onReject,
}: RiskHitlPanelProps) {
  const [note, setNote] = useState("");
  const diffStats = parseUnifiedDiff(run.final_diff);

  const totalInput = run.usage_json.reduce((acc, u) => acc + u.input_tokens, 0);
  const totalOutput = run.usage_json.reduce((acc, u) => acc + u.output_tokens, 0);

  return (
    <div className="space-y-4">
      <section className="border border-neutral-800 bg-[#0a0a0a]">
        <div className="flex items-center justify-between border-b border-neutral-800 px-4 py-2.5">
          <div className="flex items-center gap-2">
            {run.risk_level === "HIGH" ? (
              <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
            ) : (
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            )}
            <h3 className="font-mono text-[11px] font-semibold tracking-widest text-neutral-200 uppercase">
              Risk Gate
            </h3>
          </div>
          {showRiskAssessment && run.risk_level ? <RiskBadge level={run.risk_level} /> : null}
        </div>

        <div className="p-4 font-mono text-xs">
          {!showRiskAssessment ? (
            <p className="text-neutral-500">
              Risk gate has not executed yet at this replay position. Scrub forward to `risk_gate`.
            </p>
          ) : !run.risk_level ? (
            <p className="text-neutral-500">No risk assessment recorded (run ended before gate).</p>
          ) : (
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-2 border border-neutral-800 bg-black p-2.5 text-center tabular-nums">
                <div>
                  <div className="text-[10px] text-neutral-500 uppercase">Files</div>
                  <div className="mt-0.5 text-sm text-neutral-100">{diffStats.files.length}</div>
                </div>
                <div className="border-x border-neutral-800">
                  <div className="text-[10px] text-neutral-500 uppercase">Added</div>
                  <div className="mt-0.5 text-sm text-emerald-400">+{diffStats.added}</div>
                </div>
                <div>
                  <div className="text-[10px] text-neutral-500 uppercase">Deleted</div>
                  <div className="mt-0.5 text-sm text-red-400">-{diffStats.deleted}</div>
                </div>
              </div>

              {run.risk_reasons.length > 0 ? (
                <ul className="space-y-1.5 border border-amber-500/40 bg-amber-950/20 p-3 text-[11px] text-amber-200">
                  {run.risk_reasons.map((reason) => (
                    <li key={reason} className="flex items-start gap-2">
                      <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0 text-amber-400" />
                      <span>{reason}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-[11px] text-neutral-400">
                  No high-risk rules triggered. Eligible for automated Draft PR.
                </p>
              )}

              {run.pr_url ? (
                <a
                  href={run.pr_url}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center justify-between border border-emerald-500/40 bg-emerald-950/20 px-3 py-2 text-[11px] text-emerald-300 hover:bg-emerald-950/40"
                >
                  <span className="truncate">{run.pr_url}</span>
                  <ExternalLink className="ml-2 h-3.5 w-3.5 shrink-0" />
                </a>
              ) : run.status === "PR_OPENED" ? (
                <div className="border border-emerald-500/40 bg-emerald-950/20 px-3 py-2 text-[11px] text-emerald-300">
                  Draft PR approved in dry-run mode (no live GitHub URL created).
                </div>
              ) : null}

              {run.reviewer_note ? (
                <div className="border border-neutral-800 bg-black px-3 py-2 text-[11px] text-neutral-300">
                  <span className="text-neutral-500 uppercase">Reviewer note: </span>
                  {run.reviewer_note}
                </div>
              ) : null}
            </div>
          )}
        </div>
      </section>

      {showHitlActions ? (
        <section className="border border-amber-500/60 bg-amber-950/15 p-4">
          <div className="flex items-center justify-between">
            <h3 className="font-mono text-[11px] font-semibold tracking-widest text-amber-300 uppercase">
              HITL Approval Required
            </h3>
            {mode === "replay" ? (
              <span className="border border-amber-500/40 px-1.5 py-0.5 font-mono text-[9px] text-amber-300 uppercase">
                Simulated
              </span>
            ) : null}
          </div>
          <p className="mt-1.5 font-mono text-[11px] text-amber-100/80">
            This patch triggered high-risk rules. Review the diff before opening a Draft PR.
          </p>
          <textarea
            value={note}
            onChange={(e) => setNote(e.target.value)}
            rows={2}
            placeholder="Optional reviewer note..."
            className="mt-3 w-full border border-neutral-700 bg-black px-3 py-2 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-amber-400 focus:outline-none"
          />
          {decisionError ? (
            <div className="mt-2 border border-red-500/50 bg-red-950/30 px-2.5 py-1.5 font-mono text-[11px] text-red-300">
              {decisionError}
            </div>
          ) : null}
          <div className="mt-3 flex flex-col gap-2">
            <button
              type="button"
              disabled={decisionInFlight}
              onClick={() => onApprove(note)}
              className="flex w-full items-center justify-center gap-1.5 border border-emerald-400 bg-emerald-500 px-3 py-2 font-mono text-xs font-semibold tracking-wider text-black uppercase hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Check className="h-3.5 w-3.5" />
              {decisionInFlight ? "Submitting..." : "Approve & Open Draft PR"}
            </button>
            <button
              type="button"
              disabled={decisionInFlight}
              onClick={() => onReject(note)}
              className="flex w-full items-center justify-center gap-1.5 border border-red-500/60 bg-black px-3 py-2 font-mono text-xs font-medium tracking-wider text-red-300 uppercase hover:bg-red-950/40 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <X className="h-3.5 w-3.5" />
              Reject
            </button>
          </div>
        </section>
      ) : null}

      <section className="border border-neutral-800 bg-[#0a0a0a]">
        <div className="flex items-center justify-between border-b border-neutral-800 px-4 py-2.5">
          <h3 className="font-mono text-[11px] font-semibold tracking-widest text-neutral-200 uppercase">
            Model Usage
          </h3>
          <span className="font-mono text-[10px] text-neutral-500 tabular-nums">
            {totalInput} in / {totalOutput} out
          </span>
        </div>
        {run.usage_json.length === 0 ? (
          <div className="px-4 py-4 font-mono text-xs text-neutral-500">
            No LLM calls recorded.
          </div>
        ) : (
          <div className="divide-y divide-neutral-900">
            {run.usage_json.map((u, idx) => (
              <div
                key={`${u.task}-${idx}`}
                className="flex items-center justify-between px-4 py-2.5 font-mono text-[11px]"
              >
                <div className="min-w-0">
                  <div className="font-medium text-neutral-200 uppercase">{u.task}</div>
                  <div className="truncate text-[10px] text-neutral-500">
                    {u.provider}/{u.model}
                  </div>
                </div>
                <div className="shrink-0 text-right text-[10px] text-neutral-400 tabular-nums">
                  <div>
                    {u.input_tokens} → {u.output_tokens} tok
                  </div>
                  <div className="text-neutral-600">
                    {u.attempts} try · {u.latency_seconds.toFixed(2)}s
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
