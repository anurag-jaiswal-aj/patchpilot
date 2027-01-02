"use client";

import {
  ChevronDown,
  ChevronRight,
  Pause,
  Play,
  RotateCcw,
  StepBack,
  StepForward,
} from "lucide-react";
import { useState } from "react";
import type { Mode, RunEventRecord, RunStatus } from "@/lib/types";

interface EventTimelineProps {
  mode: Mode;
  runStatus?: RunStatus;
  events: RunEventRecord[];
  totalEvents: number;
  replayIndex: number;
  isPlaying: boolean;
  isStreaming: boolean;
  onReplayIndexChange: (index: number) => void;
  onTogglePlay: () => void;
  onStepBack: () => void;
  onStepForward: () => void;
  onReset: () => void;
}

function summarizeEvent(event: RunEventRecord): string {
  const p = event.payload_json;
  const parts: string[] = [];
  if (typeof p.node === "string") {
    parts.push(p.node);
  }
  if (typeof p.step === "number") {
    parts.push(`step ${p.step}`);
  }
  if (typeof p.attempt === "number") {
    parts.push(`attempt ${p.attempt}`);
  }
  if (typeof p.level === "string") {
    parts.push(`risk=${p.level}`);
  }
  if (typeof p.status === "string") {
    parts.push(`status=${p.status}`);
  }
  if (typeof p.reproduced === "boolean") {
    parts.push(`reproduced=${String(p.reproduced)}`);
  }
  if (typeof p.passed === "boolean") {
    parts.push(`passed=${String(p.passed)}`);
  }
  if (typeof p.mode === "string") {
    parts.push(p.mode);
  }
  if (typeof p.elapsed_seconds === "number") {
    parts.push(`${p.elapsed_seconds.toFixed(2)}s`);
  }
  if (typeof p.fixture === "string") {
    parts.push(p.fixture);
  }
  if (typeof p.error === "string") {
    parts.push(p.error);
  }
  if (typeof p.prior_run_id === "string") {
    parts.push(`prior=${p.prior_run_id.slice(0, 8)}`);
  }
  if (typeof p.hit_count === "number") {
    parts.push(`hit #${p.hit_count}`);
  }
  if (typeof p.reason === "string") {
    parts.push(p.reason);
  }
  return parts.join(" · ");
}

function eventAccentClass(eventType: string): string {
  if (eventType === "run.failed" || eventType === "hitl.rejected") {
    return "text-red-300";
  }
  if (eventType === "run.deduplicated") {
    return "text-violet-300";
  }
  if (
    eventType === "risk_gate.evaluated" ||
    eventType === "pr.dry_run" ||
    eventType === "pr.circuit_breaker"
  ) {
    return "text-amber-300";
  }
  if (eventType === "pr.opened" || eventType === "hitl.approved") {
    return "text-emerald-300";
  }
  if (eventType === "run.completed") {
    return "text-neutral-100";
  }
  return "text-sky-300";
}

function formatTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  return `${date.toLocaleTimeString("en-US", {
    timeZone: "UTC",
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  })}Z`;
}

export function EventTimeline({
  mode,
  runStatus,
  events,
  totalEvents,
  replayIndex,
  isPlaying,
  isStreaming,
  onReplayIndexChange,
  onTogglePlay,
  onStepBack,
  onStepForward,
  onReset,
}: EventTimelineProps) {
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);

  return (
    <section className="flex min-w-0 flex-col border border-neutral-800 bg-[#0a0a0a]">
      <div className="flex items-center justify-between border-b border-neutral-800 px-4 py-2.5">
        <div className="flex items-center gap-2">
          <h3 className="font-mono text-[11px] font-semibold tracking-widest text-neutral-200 uppercase">
            Execution Timeline
          </h3>
          <span className="font-mono text-[10px] text-neutral-500">
            ({events.length}/{totalEvents} events)
          </span>
        </div>
        {mode === "live" && isStreaming ? (
          <span className="inline-flex items-center gap-1.5 border border-sky-500/40 bg-sky-950/30 px-1.5 py-0.5 font-mono text-[10px] tracking-wider text-sky-300 uppercase">
            <span className="h-1.5 w-1.5 animate-pulse bg-sky-400" />
            SSE Live
          </span>
        ) : null}
      </div>

      {mode === "replay" ? (
        <div className="flex flex-wrap items-center gap-2 border-b border-neutral-800 bg-black px-4 py-2">
          <button
            type="button"
            onClick={onTogglePlay}
            disabled={totalEvents === 0}
            className="inline-flex items-center gap-1 border border-neutral-700 bg-[#0a0a0a] px-2.5 py-1 font-mono text-[10px] tracking-wider text-neutral-200 uppercase hover:border-neutral-400 disabled:opacity-40"
          >
            {isPlaying ? <Pause className="h-3 w-3" /> : <Play className="h-3 w-3" />}
            {isPlaying ? "Pause" : "Play"}
          </button>
          <button
            type="button"
            onClick={onStepBack}
            aria-label="Step back"
            disabled={replayIndex <= 0}
            className="border border-neutral-700 bg-[#0a0a0a] p-1 text-neutral-300 hover:border-neutral-400 disabled:opacity-40"
          >
            <StepBack className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={onStepForward}
            aria-label="Step forward"
            disabled={replayIndex >= totalEvents}
            className="border border-neutral-700 bg-[#0a0a0a] p-1 text-neutral-300 hover:border-neutral-400 disabled:opacity-40"
          >
            <StepForward className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={onReset}
            className="inline-flex items-center gap-1 border border-neutral-700 bg-[#0a0a0a] px-2.5 py-1 font-mono text-[10px] tracking-wider text-neutral-300 uppercase hover:border-neutral-400"
          >
            <RotateCcw className="h-3 w-3" />
            Reset
          </button>
          <input
            type="range"
            min={0}
            max={totalEvents}
            value={replayIndex}
            onChange={(e) => onReplayIndexChange(Number(e.target.value))}
            aria-label="Replay event scrubber"
            className="mx-1 h-1 min-w-20 flex-1 cursor-pointer accent-neutral-100 sm:mx-2"
          />
          <span className="font-mono text-[10px] text-neutral-400 tabular-nums">
            seq {replayIndex}/{totalEvents}
          </span>
        </div>
      ) : null}

      <div className="max-h-96 overflow-y-auto divide-y divide-neutral-900">
        {events.length === 0 ? (
          <div className="px-4 py-6 font-mono text-xs text-neutral-500">
            {mode === "replay"
              ? "Scrubber at start (seq 0). Press Play or Step Forward to replay events."
              : isStreaming || runStatus === "QUEUED" || runStatus === "RUNNING"
                ? "Waiting for events..."
                : "No step events recorded (run imported via telemetry or completed offline)."}
          </div>
        ) : (
          events.map((event) => {
            const isExpanded = expandedSeq === event.seq;
            const summary = summarizeEvent(event);
            return (
              <div key={event.seq} className="bg-[#0a0a0a]">
                <button
                  type="button"
                  onClick={() => setExpandedSeq(isExpanded ? null : event.seq)}
                  className="flex w-full items-center gap-2 px-3 py-2 text-left hover:bg-[#111111] sm:gap-3 sm:px-4"
                >
                  <span className="w-7 shrink-0 font-mono text-[10px] text-neutral-600 tabular-nums sm:w-8">
                    #{event.seq}
                  </span>
                  <span
                    className={`w-28 shrink-0 truncate font-mono text-[11px] font-medium sm:w-36 ${eventAccentClass(event.event_type)}`}
                  >
                    {event.event_type}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-neutral-400">
                    {summary}
                  </span>
                  <span className="shrink-0 font-mono text-[10px] text-neutral-600 tabular-nums">
                    {formatTime(event.created_at)}
                  </span>
                  {isExpanded ? (
                    <ChevronDown className="h-3.5 w-3.5 shrink-0 text-neutral-500" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5 shrink-0 text-neutral-600" />
                  )}
                </button>
                {isExpanded ? (
                  <pre className="overflow-x-auto border-t border-neutral-900 bg-black px-4 py-3 font-mono text-[11px] leading-relaxed text-neutral-300">
                    {JSON.stringify(event.payload_json, null, 2)}
                  </pre>
                ) : null}
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
