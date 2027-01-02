"use client";

import { ChevronDown, ChevronRight, GitBranch, Plus, RefreshCw, Terminal } from "lucide-react";
import { useState } from "react";
import type { Mode, RunSummary } from "@/lib/types";
import { RiskBadge, StatusBadge } from "./status-badge";

interface SidebarProps {
  mode: Mode;
  bootState: "connecting" | "online" | "offline";
  apiOnline: boolean;
  runs: RunSummary[];
  selectedRunId: string | null;
  onModeChange: (mode: Mode) => void;
  onSelectRun: (runId: string) => void;
  onNewRun: () => void;
  onInstallAction: () => void;
  onRefresh: () => void;
}

function formatShortTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return `${date.toLocaleString("en-US", {
    timeZone: "UTC",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  })} UTC`;
}

export function Sidebar({
  mode,
  bootState,
  apiOnline,
  runs,
  selectedRunId,
  onModeChange,
  onSelectRun,
  onNewRun,
  onInstallAction,
  onRefresh,
}: SidebarProps) {
  const [mobileRunsOpen, setMobileRunsOpen] = useState(false);

  return (
    <aside className="flex w-full shrink-0 flex-col border-b border-neutral-800 bg-[#0a0a0a] lg:h-screen lg:w-80 lg:border-r lg:border-b-0">
      <div className="border-b border-neutral-800 px-4 py-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-neutral-100" strokeWidth={1.75} />
            <span className="font-mono text-sm font-semibold tracking-widest text-neutral-100 uppercase">
              PatchPilot
            </span>
          </div>
          <span
            className={`inline-flex items-center gap-1.5 border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
              bootState === "online"
                ? "border-emerald-500/40 text-emerald-300"
                : bootState === "connecting"
                  ? "border-neutral-600 text-neutral-300"
                  : "border-amber-500/40 text-amber-300"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 ${
                bootState === "online"
                  ? "bg-emerald-400"
                  : bootState === "connecting"
                    ? "animate-pulse bg-neutral-400"
                    : "bg-amber-400"
              }`}
            />
            {bootState === "online"
              ? "API OK"
              : bootState === "connecting"
                ? "Waking API..."
                : "DEMO"}
          </span>
        </div>

        <div className="mt-4 grid grid-cols-2 border border-neutral-800">
          <button
            type="button"
            onClick={() => onModeChange("live")}
            className={`px-3 py-1.5 font-mono text-[11px] font-medium tracking-wider uppercase transition-colors ${
              mode === "live"
                ? "bg-neutral-100 text-black"
                : "bg-black text-neutral-400 hover:text-neutral-200"
            }`}
          >
            Live
          </button>
          <button
            type="button"
            onClick={() => onModeChange("replay")}
            className={`border-l border-neutral-800 px-3 py-1.5 font-mono text-[11px] font-medium tracking-wider uppercase transition-colors ${
              mode === "replay"
                ? "bg-neutral-100 text-black"
                : "bg-black text-neutral-400 hover:text-neutral-200"
            }`}
          >
            Replay
          </button>
        </div>

        <div className="mt-3 flex gap-2">
          <button
            type="button"
            onClick={onNewRun}
            disabled={!apiOnline}
            title={
              apiOnline
                ? "Start a live remediation run"
                : "Connect a live FastAPI backend to launch new runs"
            }
            className="flex flex-1 items-center justify-center gap-1.5 border border-neutral-200 bg-neutral-100 px-3 py-1.5 font-mono text-xs font-medium tracking-wider text-black uppercase transition-colors hover:bg-white disabled:cursor-not-allowed disabled:border-neutral-800 disabled:bg-neutral-900 disabled:text-neutral-600"
          >
            <Plus className="h-3.5 w-3.5" />
            New Run
          </button>
          <button
            type="button"
            onClick={onRefresh}
            aria-label="Refresh runs"
            className="flex items-center justify-center border border-neutral-800 bg-black px-2.5 py-1.5 text-neutral-400 transition-colors hover:border-neutral-600 hover:text-neutral-100"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>

        <button
          type="button"
          onClick={onInstallAction}
          className="mt-2 flex w-full items-center justify-center gap-1.5 border border-neutral-800 bg-black px-3 py-1.5 font-mono text-[11px] tracking-wider text-neutral-300 uppercase transition-colors hover:border-emerald-500/60 hover:text-emerald-300"
        >
          <GitBranch className="h-3.5 w-3.5" />
          Install Action
        </button>
      </div>

      <div className="flex items-center justify-between border-b border-neutral-800 px-4 py-2">
        <span className="font-mono text-[10px] tracking-widest text-neutral-500 uppercase">
          {mode === "live" ? "Persisted Runs" : "Demo Traces"} ({runs.length})
        </span>
        <button
          type="button"
          onClick={() => setMobileRunsOpen((prev) => !prev)}
          aria-expanded={mobileRunsOpen}
          className="inline-flex items-center gap-1 border border-neutral-800 bg-black px-2 py-0.5 font-mono text-[10px] text-neutral-300 uppercase lg:hidden"
        >
          {mobileRunsOpen ? "Hide" : "Select"}
          {mobileRunsOpen ? (
            <ChevronDown className="h-3 w-3" />
          ) : (
            <ChevronRight className="h-3 w-3" />
          )}
        </button>
      </div>

      <div
        className={`${
          mobileRunsOpen ? "block max-h-72" : "hidden"
        } overflow-y-auto lg:block lg:max-h-none lg:flex-1`}
      >
        {runs.length === 0 ? (
          <div className="px-4 py-8 font-mono text-xs text-neutral-500">
            No runs available yet. Trigger a run or switch to Replay Mode.
          </div>
        ) : (
          runs.map((run) => {
            const active = run.id === selectedRunId;
            return (
              <button
                key={run.id}
                type="button"
                onClick={() => {
                  onSelectRun(run.id);
                  setMobileRunsOpen(false);
                }}
                className={`block w-full border-b border-neutral-800/80 px-4 py-3 text-left transition-colors ${
                  active
                    ? "border-l-2 border-l-neutral-100 bg-[#111111]"
                    : "border-l-2 border-l-transparent hover:bg-neutral-950"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-xs font-medium text-neutral-100">
                    {run.fixture_id}
                  </span>
                  <span className="shrink-0 font-mono text-[10px] text-neutral-500">
                    {run.id.slice(0, 8)}
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                  <StatusBadge status={run.status} />
                  {run.risk_level ? <RiskBadge level={run.risk_level} /> : null}
                </div>
                <div className="mt-2 font-mono text-[10px] text-neutral-500">
                  {formatShortTime(run.created_at)}
                </div>
              </button>
            );
          })
        )}
      </div>
    </aside>
  );
}
