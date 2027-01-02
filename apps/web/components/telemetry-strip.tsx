"use client";

import { RefreshCw } from "lucide-react";
import type { OutcomeMetrics } from "@/lib/types";

interface TelemetryStripProps {
  metrics: OutcomeMetrics;
  syncing?: boolean;
  onSyncPrs?: () => void;
}

export function TelemetryStrip({ metrics, syncing = false, onSyncPrs }: TelemetryStripProps) {
  const mergeRateLabel =
    metrics.merge_acceptance_rate === null
      ? "n/a"
      : `${(metrics.merge_acceptance_rate * 100).toFixed(0)}%`;
  const langEntries = Object.entries(metrics.by_language).sort(([a], [b]) => a.localeCompare(b));

  return (
    <div className="flex flex-wrap items-center justify-between gap-x-5 gap-y-1.5 border-b border-neutral-800 bg-[#070707] px-4 py-2 font-mono text-[10px] tabular-nums lg:px-6">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5">
        <span className="tracking-widest text-neutral-500 uppercase">Telemetry</span>
        <span className="text-neutral-400">
          Verified <strong className="text-neutral-100">{metrics.verified_runs}</strong>/
          {metrics.total_runs}
        </span>
        {langEntries.length > 0 ? (
          <span className="inline-flex flex-wrap items-center gap-1.5 text-neutral-400">
            {langEntries.map(([lang, count]) => (
              <span
                key={lang}
                className="border border-neutral-800 bg-black px-1.5 py-0.5 text-[9px] text-neutral-300 uppercase"
              >
                {lang} {count}
              </span>
            ))}
          </span>
        ) : null}
        <span className="text-neutral-400">
          Dedup Saved <strong className="text-violet-300">{metrics.deduplicated_runs}</strong>
        </span>
        <span className="text-neutral-400">
          Avg Cost{" "}
          <strong className="text-neutral-100">
            ${metrics.avg_estimated_cost_usd.toFixed(6)}
          </strong>
        </span>
        <span className="text-neutral-400">
          PRs <strong className="text-neutral-100">{metrics.tracked_prs}</strong> (open{" "}
          <strong className="text-neutral-200">{metrics.open_prs}</strong>, merge{" "}
          <strong className="text-emerald-300">{mergeRateLabel}</strong>)
        </span>
        {metrics.signing_key_id ? (
          <span className="text-neutral-400">
            Ed25519 <strong className="text-emerald-300">{metrics.signing_key_id}</strong>
          </span>
        ) : null}
      </div>
      {onSyncPrs ? (
        <button
          type="button"
          onClick={onSyncPrs}
          disabled={syncing || metrics.tracked_prs === 0}
          className="inline-flex items-center gap-1 border border-neutral-800 bg-black px-2 py-0.5 text-[10px] text-neutral-300 uppercase transition-colors hover:border-neutral-500 hover:text-neutral-100 disabled:cursor-not-allowed disabled:opacity-45"
        >
          <RefreshCw className={`h-2.5 w-2.5 ${syncing ? "animate-spin" : ""}`} />
          {syncing ? "Syncing..." : "Sync PRs"}
        </button>
      ) : null}
    </div>
  );
}
