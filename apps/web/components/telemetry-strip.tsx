"use client";

import type { OutcomeMetrics } from "@/lib/types";

interface TelemetryStripProps {
  metrics: OutcomeMetrics;
}

export function TelemetryStrip({ metrics }: TelemetryStripProps) {
  const mergeRateLabel =
    metrics.merge_acceptance_rate === null
      ? "n/a"
      : `${(metrics.merge_acceptance_rate * 100).toFixed(0)}%`;

  return (
    <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 border-b border-neutral-800 bg-[#070707] px-6 py-2 font-mono text-[10px] tabular-nums">
      <span className="tracking-widest text-neutral-500 uppercase">Telemetry</span>
      <span className="text-neutral-400">
        Verified <strong className="text-neutral-100">{metrics.verified_runs}</strong>/
        {metrics.total_runs}
      </span>
      <span className="text-neutral-400">
        Dedup Saved <strong className="text-violet-300">{metrics.deduplicated_runs}</strong>
      </span>
      <span className="text-neutral-400">
        Avg Cost{" "}
        <strong className="text-neutral-100">${metrics.avg_estimated_cost_usd.toFixed(6)}</strong>
      </span>
      <span className="text-neutral-400">
        PRs <strong className="text-neutral-100">{metrics.tracked_prs}</strong> (merge{" "}
        <strong className="text-emerald-300">{mergeRateLabel}</strong>)
      </span>
      {metrics.signing_key_id ? (
        <span className="text-neutral-400">
          Ed25519 <strong className="text-emerald-300">{metrics.signing_key_id}</strong>
        </span>
      ) : null}
    </div>
  );
}
