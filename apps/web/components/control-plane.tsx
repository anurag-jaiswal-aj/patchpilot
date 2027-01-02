"use client";

import { AlertCircle } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  approveRun,
  fetchHealth,
  fetchOutcomeMetrics,
  fetchRunDetail,
  fetchRuns,
  isAbortError,
  rejectRun,
  subscribeRunEvents,
  syncAllPrs,
  syncRunPr,
} from "@/lib/api";
import { createDemoRuns } from "@/lib/demo-runs";
import {
  TERMINAL_OR_PAUSED_STATUSES,
  type DemoRunSnapshot,
  type Mode,
  type OutcomeMetrics,
  type PROutcomeRecord,
  type RunEventRecord,
  type RunRecord,
  type RunSummary,
} from "@/lib/types";
import { DiffViewer } from "./diff-viewer";
import { EventTimeline } from "./event-timeline";
import { InstallActionModal } from "./install-action-modal";
import { NewRunModal } from "./new-run-modal";
import { ProofCard } from "./proof-card";
import { RiskHitlPanel } from "./risk-hitl-panel";
import { Sidebar } from "./sidebar";
import { RiskBadge, StatusBadge } from "./status-badge";
import { TelemetryStrip } from "./telemetry-strip";

function mergeEvents(existing: RunEventRecord[], incoming: RunEventRecord): RunEventRecord[] {
  if (existing.some((item) => item.seq === incoming.seq)) {
    return existing;
  }
  return [...existing, incoming].sort((a, b) => a.seq - b.seq);
}

function toSummary(run: RunRecord): RunSummary {
  return {
    id: run.id,
    status: run.status,
    fixture_id: run.fixture_id,
    repo_url: run.repo_url,
    risk_level: run.risk_level,
    risk_reasons: run.risk_reasons,
    final_diff: run.final_diff,
    pr_url: run.pr_url,
    reviewer_note: run.reviewer_note,
    abort_reason: run.abort_reason,
    usage_json: run.usage_json,
    created_at: run.created_at,
    updated_at: run.updated_at,
  };
}

export function ControlPlane() {
  const baseDemoRuns = useMemo<DemoRunSnapshot[]>(() => createDemoRuns(), []);
  const defaultDemoRun = useMemo<DemoRunSnapshot | null>(
    () =>
      baseDemoRuns.find((item) => item.run.fixture_id === "sample_bug_03") ??
      baseDemoRuns[0] ??
      null,
    [baseDemoRuns]
  );

  const [bootState, setBootState] = useState<"connecting" | "online" | "offline">("connecting");
  const [mode, setMode] = useState<Mode>("live");
  const [apiOnline, setApiOnline] = useState(false);
  const [publicByokEnabled, setPublicByokEnabled] = useState(false);
  const [fallbackBanner, setFallbackBanner] = useState<string | null>(null);
  const bootAbortRef = useRef<AbortController | null>(null);

  const [liveRuns, setLiveRuns] = useState<RunSummary[]>([]);
  const [selectedLiveRun, setSelectedLiveRun] = useState<RunRecord | null>(null);
  const [liveEvents, setLiveEvents] = useState<RunEventRecord[]>([]);
  const [isStreaming, setIsStreaming] = useState(false);

  const [demoOverrides, setDemoOverrides] = useState<Record<string, DemoRunSnapshot>>({});
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [replayIndex, setReplayIndex] = useState<number>(defaultDemoRun?.events.length ?? 0);
  const [isPlaying, setIsPlaying] = useState(false);

  const [newRunOpen, setNewRunOpen] = useState(false);
  const [installActionOpen, setInstallActionOpen] = useState(false);
  const [decisionInFlight, setDecisionInFlight] = useState(false);
  const [decisionError, setDecisionError] = useState<string | null>(null);
  const [resetCount, setResetCount] = useState(0);
  const [metrics, setMetrics] = useState<OutcomeMetrics | null>(null);
  const [syncedPr, setSyncedPr] = useState<PROutcomeRecord | null>(null);
  const [syncingPr, setSyncingPr] = useState(false);
  const [syncingAllPrs, setSyncingAllPrs] = useState(false);

  const activeDemoSnapshots = useMemo<DemoRunSnapshot[]>(
    () => baseDemoRuns.map((snapshot) => demoOverrides[snapshot.run.id] ?? snapshot),
    [baseDemoRuns, demoOverrides]
  );

  const openReplayFallback = useCallback(
    (banner: string | null) => {
      setMode("replay");
      setSelectedRunId(defaultDemoRun?.run.id ?? null);
      setReplayIndex(defaultDemoRun?.events.length ?? 0);
      setFallbackBanner(banner);
    },
    [defaultDemoRun]
  );

  const loadLiveRuns = useCallback(
    async ({
      allowAutoSwitch,
      signal,
    }: {
      allowAutoSwitch: boolean;
      signal?: AbortSignal;
    }) => {
      try {
        const health = await fetchHealth(signal);
        if (signal?.aborted) {
          return;
        }
        setBootState("online");
        setApiOnline(true);
        setPublicByokEnabled(Boolean(health.public_byok_enabled));
        const [runs, outcomeMetrics] = await Promise.all([
          fetchRuns(50, signal),
          fetchOutcomeMetrics(signal).catch((err: unknown) => {
            if (isAbortError(err)) {
              throw err;
            }
            return null;
          }),
        ]);
        if (signal?.aborted) {
          return;
        }
        setLiveRuns(runs);
        if (outcomeMetrics) {
          setMetrics(outcomeMetrics);
        }
        if (allowAutoSwitch) {
          if (runs.length > 0) {
            setMode("live");
            setSelectedRunId(runs[0]?.id ?? null);
            setFallbackBanner(null);
          } else {
            openReplayFallback(
              "FastAPI is online with 0 persisted runs — showing Replay Mode demo traces."
            );
          }
        }
      } catch (err: unknown) {
        if (isAbortError(err) || signal?.aborted) {
          return;
        }
        setBootState("offline");
        setApiOnline(false);
        if (allowAutoSwitch) {
          openReplayFallback(
            "Interactive Replay Mode — exploring captured production traces with zero cold start. Connect a FastAPI backend for live runs."
          );
        }
      }
    },
    [openReplayFallback]
  );

  useEffect(() => {
    const controller = new AbortController();
    bootAbortRef.current = controller;
    void loadLiveRuns({ allowAutoSwitch: true, signal: controller.signal });
    return () => {
      controller.abort();
      if (bootAbortRef.current === controller) {
        bootAbortRef.current = null;
      }
    };
  }, [loadLiveRuns]);

  const refreshLiveRunDetail = useCallback(async (runId: string, signal?: AbortSignal) => {
    try {
      const detail = await fetchRunDetail(runId, signal);
      if (signal?.aborted) {
        return null;
      }
      const mergedRun: RunRecord = {
        ...detail.run,
        proof_bundle_json: detail.proof_bundle ?? detail.run.proof_bundle_json ?? null,
      };
      setSelectedLiveRun(mergedRun);
      setLiveEvents(detail.events);
      setLiveRuns((prev) => {
        const next = prev.map((item) => (item.id === runId ? toSummary(mergedRun) : item));
        return next.some((item) => item.id === runId) ? next : [toSummary(mergedRun), ...next];
      });
      return detail;
    } catch {
      return null;
    }
  }, []);

  // Load detail & attach SSE subscription when in Live Mode.
  useEffect(() => {
    if (mode !== "live" || !selectedRunId) {
      setIsStreaming(false);
      return;
    }
    setDecisionError(null);
    const controller = new AbortController();
    let cancelled = false;
    let unsubscribe: (() => void) | null = null;

    void (async () => {
      const detail = await refreshLiveRunDetail(selectedRunId, controller.signal);
      if (cancelled || !detail) {
        return;
      }
      if (TERMINAL_OR_PAUSED_STATUSES.has(detail.run.status)) {
        setIsStreaming(false);
        return;
      }
      const lastSeq = detail.events.at(-1)?.seq ?? 0;
      setIsStreaming(true);
      unsubscribe = subscribeRunEvents(selectedRunId, {
        afterSeq: lastSeq,
        onEvent: (event) => {
          if (cancelled) {
            return;
          }
          setLiveEvents((prev) => mergeEvents(prev, event));
        },
        onClose: () => {
          if (cancelled) {
            return;
          }
          setIsStreaming(false);
          void refreshLiveRunDetail(selectedRunId);
        },
      });
    })();

    return () => {
      cancelled = true;
      controller.abort();
      setIsStreaming(false);
      unsubscribe?.();
    };
  }, [mode, selectedRunId, refreshLiveRunDetail]);

  const activeDemo = useMemo<DemoRunSnapshot | null>(() => {
    if (mode !== "replay") {
      return null;
    }
    return (
      activeDemoSnapshots.find((s) => s.run.id === selectedRunId) ??
      activeDemoSnapshots[0] ??
      null
    );
  }, [mode, activeDemoSnapshots, selectedRunId]);

  // Playback interval for Replay Mode.
  useEffect(() => {
    if (mode !== "replay" || !isPlaying || !activeDemo) {
      return;
    }
    if (replayIndex >= activeDemo.events.length) {
      setIsPlaying(false);
      return;
    }
    const timer = setInterval(() => {
      setReplayIndex((prev) => {
        const next = prev + 1;
        if (next >= activeDemo.events.length) {
          setIsPlaying(false);
          return activeDemo.events.length;
        }
        return next;
      });
    }, 650);
    return () => clearInterval(timer);
  }, [mode, isPlaying, activeDemo, replayIndex]);

  const handleModeChange = (nextMode: Mode) => {
    setIsPlaying(false);
    setDecisionError(null);
    setMode(nextMode);
    if (nextMode === "replay") {
      const target =
        activeDemoSnapshots.find((item) => item.run.fixture_id === "sample_bug_03") ??
        activeDemoSnapshots[0] ??
        null;
      setSelectedRunId(target?.run.id ?? null);
      setReplayIndex(target?.events.length ?? 0);
    } else {
      setFallbackBanner(null);
      const firstLive = liveRuns[0];
      setSelectedRunId(firstLive?.id ?? null);
      void loadLiveRuns({ allowAutoSwitch: false });
    }
  };

  const handleSelectRun = (runId: string) => {
    setIsPlaying(false);
    setDecisionError(null);
    setSelectedRunId(runId);
    if (mode === "replay") {
      const target = activeDemoSnapshots.find((s) => s.run.id === runId);
      setReplayIndex(target?.events.length ?? 0);
    }
  };

  const handleRunCreated = (created: RunRecord) => {
    setMode("live");
    setFallbackBanner(null);
    setLiveRuns((prev) => [toSummary(created), ...prev.filter((r) => r.id !== created.id)]);
    setSelectedLiveRun(created);
    setLiveEvents([]);
    setSelectedRunId(created.id);
  };

  const handleResetReplay = () => {
    if (!activeDemo) {
      return;
    }
    setIsPlaying(false);
    setDecisionError(null);
    setDemoOverrides((prev) => {
      if (!(activeDemo.run.id in prev)) {
        return prev;
      }
      const next = { ...prev };
      delete next[activeDemo.run.id];
      return next;
    });
    setReplayIndex(0);
    setResetCount((prev) => prev + 1);
  };

  const handleApprove = async (note: string) => {
    const targetRun = mode === "live" ? selectedLiveRun : activeDemo?.run ?? null;
    if (!targetRun || decisionInFlight) {
      return;
    }
    setDecisionError(null);

    if (mode === "replay" && activeDemo) {
      const nextSeq = (activeDemo.events.at(-1)?.seq ?? 0) + 1;
      const nowIso = new Date().toISOString();
      const updatedRun: RunRecord = {
        ...activeDemo.run,
        status: "PR_OPENED",
        reviewer_note: note.trim() || "Approved in Replay Mode simulation",
        updated_at: nowIso,
      };
      const updatedEvents: RunEventRecord[] = [
        ...activeDemo.events,
        {
          run_id: activeDemo.run.id,
          seq: nextSeq,
          event_type: "pr.dry_run",
          payload_json: {
            branch: `patchpilot/${activeDemo.run.id.slice(0, 8)}`,
            title: `fix(${activeDemo.run.fixture_id}): simulated draft PR`,
            dry_run: true,
            reason: "Replay Mode simulation",
          },
          created_at: nowIso,
        },
        {
          run_id: activeDemo.run.id,
          seq: nextSeq + 1,
          event_type: "hitl.approved",
          payload_json: {
            status: "PR_OPENED",
            dry_run: true,
            reviewer_note: note.trim() || "Approved in Replay Mode simulation",
          },
          created_at: nowIso,
        },
      ];
      setDemoOverrides((prev) => ({
        ...prev,
        [activeDemo.run.id]: { run: updatedRun, events: updatedEvents },
      }));
      setReplayIndex(updatedEvents.length);
      return;
    }

    setDecisionInFlight(true);
    try {
      await approveRun(targetRun.id, note);
      await refreshLiveRunDetail(targetRun.id);
    } catch (err: unknown) {
      setDecisionError(err instanceof Error ? err.message : "Approval failed");
    } finally {
      setDecisionInFlight(false);
    }
  };

  const handleReject = async (note: string) => {
    const targetRun = mode === "live" ? selectedLiveRun : activeDemo?.run ?? null;
    if (!targetRun || decisionInFlight) {
      return;
    }
    setDecisionError(null);

    if (mode === "replay" && activeDemo) {
      const nextSeq = (activeDemo.events.at(-1)?.seq ?? 0) + 1;
      const nowIso = new Date().toISOString();
      const updatedRun: RunRecord = {
        ...activeDemo.run,
        status: "REJECTED",
        reviewer_note: note.trim() || "Rejected in Replay Mode simulation",
        updated_at: nowIso,
      };
      const updatedEvents: RunEventRecord[] = [
        ...activeDemo.events,
        {
          run_id: activeDemo.run.id,
          seq: nextSeq,
          event_type: "hitl.rejected",
          payload_json: {
            status: "REJECTED",
            reviewer_note: note.trim() || "Rejected in Replay Mode simulation",
          },
          created_at: nowIso,
        },
      ];
      setDemoOverrides((prev) => ({
        ...prev,
        [activeDemo.run.id]: { run: updatedRun, events: updatedEvents },
      }));
      setReplayIndex(updatedEvents.length);
      return;
    }

    setDecisionInFlight(true);
    try {
      await rejectRun(targetRun.id, note);
      await refreshLiveRunDetail(targetRun.id);
    } catch (err: unknown) {
      setDecisionError(err instanceof Error ? err.message : "Rejection failed");
    } finally {
      setDecisionInFlight(false);
    }
  };

  const sidebarRuns: RunSummary[] =
    mode === "live" ? liveRuns : activeDemoSnapshots.map((snapshot) => toSummary(snapshot.run));
  const activeRun: RunRecord | null = mode === "live" ? selectedLiveRun : activeDemo?.run ?? null;
  const totalEvents = mode === "live" ? liveEvents.length : activeDemo?.events.length ?? 0;
  const visibleEvents: RunEventRecord[] =
    mode === "live" ? liveEvents : (activeDemo?.events ?? []).slice(0, replayIndex);

  // Progressive reveal in Replay Mode synced to scrubber position.
  const patchReached =
    mode === "live" ||
    visibleEvents.some(
      (e) =>
        (e.event_type === "node.completed" && e.payload_json.node === "patch" && e.payload_json.ok === true) ||
        e.event_type === "risk_gate.evaluated" ||
        e.event_type === "run.completed"
    );
  const riskReached =
    mode === "live" ||
    visibleEvents.some(
      (e) => e.event_type === "risk_gate.evaluated" || e.event_type === "run.completed"
    );
  const completedReached =
    mode === "live" || visibleEvents.some((e) => e.event_type === "run.completed");

  const showHitlActions =
    activeRun !== null && activeRun.status === "AWAITING_APPROVAL" && completedReached;

  return (
    <div className="flex min-h-screen flex-col overflow-x-hidden bg-black text-neutral-100 lg:flex-row">
      <Sidebar
        mode={mode}
        bootState={bootState}
        apiOnline={apiOnline}
        runs={sidebarRuns}
        selectedRunId={activeRun?.id ?? selectedRunId}
        onModeChange={handleModeChange}
        onSelectRun={handleSelectRun}
        onNewRun={() => setNewRunOpen(true)}
        onInstallAction={() => setInstallActionOpen(true)}
        onRefresh={() => void loadLiveRuns({ allowAutoSwitch: false })}
      />

      <main className="flex min-w-0 flex-1 flex-col">
        {fallbackBanner ? (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/40 bg-amber-950/20 px-4 py-2 font-mono text-[11px] text-amber-200 lg:px-6">
            <div className="flex min-w-0 items-center gap-2">
              <AlertCircle className="h-3.5 w-3.5 shrink-0 text-amber-400" />
              <span className="break-words">{fallbackBanner}</span>
            </div>
            <button
              type="button"
              onClick={() => setFallbackBanner(null)}
              className="shrink-0 text-amber-300 hover:text-amber-100"
            >
              Dismiss
            </button>
          </div>
        ) : null}

        {apiOnline && metrics ? (
          <TelemetryStrip
            metrics={metrics}
            syncing={syncingAllPrs}
            onSyncPrs={() => {
              setSyncingAllPrs(true);
              syncAllPrs()
                .then(setMetrics)
                .catch(() => {})
                .finally(() => setSyncingAllPrs(false));
            }}
          />
        ) : null}

        {bootState === "connecting" && mode === "live" && !activeRun ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-4 p-12 font-mono text-xs">
            <div className="inline-flex items-center gap-2 border border-neutral-800 bg-[#0a0a0a] px-4 py-2 text-neutral-300">
              <span className="h-2 w-2 animate-pulse bg-emerald-400" />
              <span>Waking API &amp; connecting to Neon telemetry...</span>
            </div>
            <button
              type="button"
              onClick={() => {
                bootAbortRef.current?.abort();
                setBootState("offline");
                setApiOnline(false);
                openReplayFallback(
                  "Interactive Replay Mode — exploring captured production traces while the API wakes."
                );
              }}
              className="border border-neutral-700 bg-black px-3 py-1.5 text-[11px] tracking-wider text-neutral-200 uppercase transition-colors hover:border-neutral-400 hover:text-white"
            >
              Open Replay
            </button>
          </div>
        ) : !activeRun ? (
          <div className="flex flex-1 items-center justify-center p-6 font-mono text-xs text-neutral-500 lg:p-12">
            Select a run from the sidebar or switch to Replay Mode.
          </div>
        ) : (
          <div className="min-w-0 flex-1 overflow-y-auto p-4 lg:p-6">
            <header className="mb-6 flex flex-wrap items-start justify-between gap-4 border-b border-neutral-800 pb-4">
              <div className="min-w-0 max-w-full">
                <div className="flex flex-wrap items-center gap-2.5">
                  <h1 className="break-all font-mono text-base font-semibold tracking-tight text-neutral-100 sm:text-lg">
                    {activeRun.fixture_id}
                  </h1>
                  <StatusBadge status={activeRun.status} />
                  {riskReached && activeRun.risk_level ? (
                    <RiskBadge level={activeRun.risk_level} />
                  ) : null}
                  {mode === "replay" ? (
                    <span className="border border-neutral-700 px-1.5 py-0.5 font-mono text-[10px] tracking-wider text-neutral-400 uppercase">
                      Replay
                    </span>
                  ) : null}
                </div>
                <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-neutral-500">
                  <span className="break-all">run_id: {activeRun.id}</span>
                  {activeRun.repo_url ? (
                    <span className="break-all">repo: {activeRun.repo_url}</span>
                  ) : null}
                  {activeRun.pr_url && apiOnline && mode === "live" ? (
                    <button
                      type="button"
                      disabled={syncingPr}
                      onClick={() => {
                        setSyncingPr(true);
                        syncRunPr(activeRun.id)
                          .then((res) => {
                            setSyncedPr(res);
                            return fetchOutcomeMetrics().then(setMetrics);
                          })
                          .catch(() => setSyncedPr(null))
                          .finally(() => setSyncingPr(false));
                      }}
                      className="border border-neutral-700 bg-black px-1.5 py-0 text-[10px] text-neutral-300 hover:border-neutral-400 hover:text-neutral-100 disabled:opacity-50"
                    >
                      {syncingPr ? "Syncing PR..." : "Sync PR Status"}
                    </button>
                  ) : null}
                  {syncedPr && syncedPr.run_id === activeRun.id ? (
                    <span className="border border-emerald-500/40 px-1.5 py-0 text-[10px] text-emerald-300 uppercase">
                      PR {syncedPr.pr_state}
                      {syncedPr.human_edited ? " · human-edited" : ""}
                    </span>
                  ) : null}
                </div>
                {activeRun.abort_reason ? (
                  <div
                    className={`mt-2 border px-3 py-1.5 font-mono text-[11px] ${
                      activeRun.status === "DEDUPLICATED"
                        ? "border-violet-500/40 bg-violet-950/20 text-violet-200"
                        : "border-red-500/40 bg-red-950/20 text-red-300"
                    }`}
                  >
                    <span>{activeRun.abort_reason}</span>
                    {(() => {
                      const dedupEvent = visibleEvents.find(
                        (e) => e.event_type === "run.deduplicated"
                      );
                      const priorRunId =
                        dedupEvent && typeof dedupEvent.payload_json.prior_run_id === "string"
                          ? dedupEvent.payload_json.prior_run_id
                          : null;
                      if (!priorRunId || !sidebarRuns.some((r) => r.id === priorRunId)) {
                        return null;
                      }
                      return (
                        <button
                          type="button"
                          onClick={() => handleSelectRun(priorRunId)}
                          className="ml-2 underline hover:text-white"
                        >
                          Open {priorRunId.slice(0, 8)}
                        </button>
                      );
                    })()}
                  </div>
                ) : null}
              </div>
            </header>

            <div className="grid grid-cols-[minmax(0,1fr)] gap-6 xl:grid-cols-[minmax(0,1fr)_340px]">
              <div className="min-w-0 space-y-6">
                <EventTimeline
                  mode={mode}
                  runStatus={activeRun.status}
                  events={visibleEvents}
                  totalEvents={totalEvents}
                  replayIndex={replayIndex}
                  isPlaying={isPlaying}
                  isStreaming={isStreaming}
                  onReplayIndexChange={(idx) => {
                    setIsPlaying(false);
                    setReplayIndex(idx);
                  }}
                  onTogglePlay={() => {
                    if (replayIndex >= totalEvents) {
                      setReplayIndex(0);
                    }
                    setIsPlaying((prev) => !prev);
                  }}
                  onStepBack={() => {
                    setIsPlaying(false);
                    setReplayIndex((prev) => Math.max(0, prev - 1));
                  }}
                  onStepForward={() => {
                    setIsPlaying(false);
                    setReplayIndex((prev) => Math.min(totalEvents, prev + 1));
                  }}
                  onReset={handleResetReplay}
                />

                <DiffViewer diff={activeRun.final_diff} hiddenByScrubber={!patchReached} />
              </div>

              <div className="min-w-0 space-y-4">
                <RiskHitlPanel
                  key={`${activeRun.id}-${resetCount}`}
                  mode={mode}
                  run={activeRun}
                  showRiskAssessment={riskReached}
                  showHitlActions={showHitlActions}
                  decisionInFlight={decisionInFlight}
                  decisionError={decisionError}
                  onApprove={(note) => void handleApprove(note)}
                  onReject={(note) => void handleReject(note)}
                />
                <ProofCard
                  bundle={activeRun.proof_bundle_json ?? null}
                  visible={riskReached}
                  runId={mode === "live" ? activeRun.id : undefined}
                />
              </div>
            </div>
          </div>
        )}
      </main>

      <NewRunModal
        open={newRunOpen}
        publicByokEnabled={publicByokEnabled}
        onClose={() => setNewRunOpen(false)}
        onCreated={handleRunCreated}
        onOpenInstallAction={() => {
          setNewRunOpen(false);
          setInstallActionOpen(true);
        }}
        onOpenReplay={() => {
          setNewRunOpen(false);
          handleModeChange("replay");
        }}
      />

      <InstallActionModal
        open={installActionOpen}
        onClose={() => setInstallActionOpen(false)}
      />
    </div>
  );
}
