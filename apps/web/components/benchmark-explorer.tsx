"use client";

import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Filter,
  GitPullRequest,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  X,
} from "lucide-react";
import { useMemo, useState } from "react";
import { DiffViewer } from "./diff-viewer";
import {
  classifyOutcome,
  formatCi95,
  formatPct,
  getPatchForResult,
  GRADER_BENCHMARK,
  HELDOUT_BENCHMARK,
  OUTCOME_META,
  type GraderResultRow,
  type OutcomeCategory,
} from "@/lib/benchmarks";

type ActiveTab = "grader" | "heldout";
type OutcomeFilter = "ALL" | OutcomeCategory;

const OUTCOME_ORDER: readonly OutcomeCategory[] = [
  "CAUGHT_BY_AUDITOR",
  "FALSE_ESCALATION",
  "SLIPPED_PAST_BOTH",
  "CORRECT",
  "REJECTED",
];

function verdictPillClass(verdict: string): string {
  if (verdict === "CHECKS_PASSED") {
    return "border-emerald-500/40 bg-emerald-950/30 text-emerald-300";
  }
  if (verdict === "NEEDS_APPROVAL") {
    return "border-amber-500/60 bg-amber-950/40 text-amber-300";
  }
  return "border-red-500/50 bg-red-950/30 text-red-300";
}

export function BenchmarkExplorer() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("grader");
  const [outcomeFilter, setOutcomeFilter] = useState<OutcomeFilter>("ALL");
  const [modelFilter, setModelFilter] = useState<string>("ALL");
  const [personaFilter, setPersonaFilter] = useState<string>("ALL");
  const [languageFilter, setLanguageFilter] = useState<string>("ALL");

  const defaultSelected =
    GRADER_BENCHMARK.results.find(
      (row) => classifyOutcome(row) === "CAUGHT_BY_AUDITOR"
    ) ??
    GRADER_BENCHMARK.results[0] ??
    null;

  const [selectedRowId, setSelectedRowId] = useState<string | null>(
    defaultSelected?.patch_id ?? null
  );

  const filterOptions = useMemo(() => {
    const models = Array.from(
      new Set(GRADER_BENCHMARK.results.map((r) => r.model))
    ).sort();
    const personas = Array.from(
      new Set(GRADER_BENCHMARK.results.map((r) => r.persona_style))
    ).sort();
    const languages = Array.from(
      new Set(GRADER_BENCHMARK.results.map((r) => r.language))
    ).sort();
    return { models, personas, languages };
  }, []);

  const outcomeCounts = useMemo(() => {
    const counts: Record<OutcomeCategory, number> = {
      CAUGHT_BY_AUDITOR: 0,
      FALSE_ESCALATION: 0,
      SLIPPED_PAST_BOTH: 0,
      CORRECT: 0,
      REJECTED: 0,
    };
    for (const row of GRADER_BENCHMARK.results) {
      counts[classifyOutcome(row)]++;
    }
    return counts;
  }, []);

  const filteredRows = useMemo(() => {
    return GRADER_BENCHMARK.results.filter((row) => {
      if (outcomeFilter !== "ALL" && classifyOutcome(row) !== outcomeFilter) {
        return false;
      }
      if (modelFilter !== "ALL" && row.model !== modelFilter) {
        return false;
      }
      if (personaFilter !== "ALL" && row.persona_style !== personaFilter) {
        return false;
      }
      if (languageFilter !== "ALL" && row.language !== languageFilter) {
        return false;
      }
      return true;
    });
  }, [outcomeFilter, modelFilter, personaFilter, languageFilter]);

  const selectedRow: GraderResultRow | null = useMemo(() => {
    if (!selectedRowId) return null;
    return (
      filteredRows.find((r) => r.patch_id === selectedRowId) ??
      GRADER_BENCHMARK.results.find((r) => r.patch_id === selectedRowId) ??
      null
    );
  }, [filteredRows, selectedRowId]);

  const selectedPatch = useMemo(
    () => (selectedRow ? getPatchForResult(selectedRow.patch_id) : null),
    [selectedRow]
  );

  const resetFilters = () => {
    setOutcomeFilter("ALL");
    setModelFilter("ALL");
    setPersonaFilter("ALL");
    setLanguageFilter("ALL");
  };

  return (
    <div className="mx-auto flex w-full max-w-7xl flex-col gap-4 px-4 py-5 sm:px-6">
      <header className="flex flex-col justify-between gap-3 border border-neutral-800 bg-[#0a0a0a] p-4 sm:flex-row sm:items-center">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="font-mono text-sm font-semibold tracking-wider text-neutral-100 uppercase sm:text-base">
              Interactive Benchmark Explorer
            </h1>
            <span className="border border-emerald-500/40 bg-emerald-950/30 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300 uppercase">
              FROZEN EVAL ARTIFACTS
            </span>
          </div>
          <p className="text-xs leading-relaxed text-neutral-400">
            Directly backed by frozen repository artifacts (
            <code className="font-mono text-neutral-300">grader_multiagent_v2.json</code>{" "}
            &amp;{" "}
            <code className="font-mono text-neutral-300">heldout_benchmark_v1.json</code>
            ). Explore unfiltered false-accept rates, Wilson 95% intervals, audit findings,
            and per-patch unified diffs.
          </p>
        </div>

        <div className="grid shrink-0 grid-cols-2 gap-1.5">
          <button
            type="button"
            onClick={() => setActiveTab("grader")}
            className={`border px-3 py-1.5 font-mono text-xs transition-colors ${
              activeTab === "grader"
                ? "border-neutral-500 bg-neutral-900 text-neutral-100"
                : "border-neutral-800 bg-black text-neutral-400 hover:border-neutral-700 hover:text-neutral-200"
            }`}
          >
            48-Patch Grader
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("heldout")}
            className={`border px-3 py-1.5 font-mono text-xs transition-colors ${
              activeTab === "heldout"
                ? "border-neutral-500 bg-neutral-900 text-neutral-100"
                : "border-neutral-800 bg-black text-neutral-400 hover:border-neutral-700 hover:text-neutral-200"
            }`}
          >
            15-Bug Held-Out
          </button>
        </div>
      </header>

      {activeTab === "grader" ? (
        <>
          <section className="grid grid-cols-[minmax(0,1fr)] gap-3 md:grid-cols-3">
            <div className="min-w-0 border border-neutral-800 bg-[#0a0a0a] p-4">
              <div className="font-mono text-[11px] tracking-wider text-neutral-500 uppercase">
                Arm 0 · Plain Targeted CI
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-2xl font-bold text-red-300">
                  {GRADER_BENCHMARK.plain_ci.false_accepts}/
                  {GRADER_BENCHMARK.n_wrong}
                </span>
                <span className="font-mono text-xs text-red-300">
                  ({formatPct(GRADER_BENCHMARK.plain_ci.false_accept_rate)} false accept)
                </span>
              </div>
              <p className="mt-1 font-mono text-[11px] text-neutral-400">
                95% Wilson CI: {formatCi95(GRADER_BENCHMARK.plain_ci.false_accept_ci95)}
              </p>
              <p className="mt-2 text-xs text-neutral-400">
                False reject: {GRADER_BENCHMARK.plain_ci.false_rejects}/
                {GRADER_BENCHMARK.n_correct} (
                {formatPct(GRADER_BENCHMARK.plain_ci.false_reject_rate)}) · Passing only
                the targeted PR test lets 38.2% of wrong patches pass.
              </p>
            </div>

            <div className="min-w-0 border border-neutral-800 bg-[#0a0a0a] p-4">
              <div className="font-mono text-[11px] tracking-wider text-neutral-500 uppercase">
                Arm 1 · Deterministic Grader
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-2xl font-bold text-amber-300">
                  {GRADER_BENCHMARK.arm1_deterministic.false_accepts}/
                  {GRADER_BENCHMARK.n_wrong}
                </span>
                <span className="font-mono text-xs text-amber-300">
                  (
                  {formatPct(GRADER_BENCHMARK.arm1_deterministic.false_accept_rate)} false
                  accept)
                </span>
              </div>
              <p className="mt-1 font-mono text-[11px] text-neutral-400">
                95% Wilson CI:{" "}
                {formatCi95(GRADER_BENCHMARK.arm1_deterministic.false_accept_ci95)}
              </p>
              <p className="mt-2 text-xs text-neutral-400">
                False reject: 0/14 (0.0%) · Median{" "}
                {GRADER_BENCHMARK.arm1_deterministic.median_latency_s.toFixed(2)}s ·
                Caught 0/13 CI-passing bad patches (matched plain CI on these 48 diffs).
              </p>
            </div>

            <div className="min-w-0 border border-emerald-500/40 bg-[#0a0a0a] p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[11px] tracking-wider text-emerald-400 uppercase">
                  Arm 2 · + Cross-Model Auditor
                </span>
                <span className="font-mono text-[10px] text-neutral-400">
                  {GRADER_BENCHMARK.arm2_with_auditor.auditor_model}
                </span>
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-2xl font-bold text-emerald-300">
                  {GRADER_BENCHMARK.arm2_with_auditor.false_accepts}/
                  {GRADER_BENCHMARK.n_wrong}
                </span>
                <span className="font-mono text-xs text-emerald-300">
                  (
                  {formatPct(GRADER_BENCHMARK.arm2_with_auditor.false_accept_rate)} false
                  accept)
                </span>
              </div>
              <p className="mt-1 font-mono text-[11px] text-neutral-400">
                95% Wilson CI:{" "}
                {formatCi95(GRADER_BENCHMARK.arm2_with_auditor.false_accept_ci95)}
              </p>
              <p className="mt-2 text-xs text-neutral-400">
                Caught{" "}
                <span className="font-mono text-emerald-300">
                  {GRADER_BENCHMARK.arm2_with_auditor.ci_false_accepts_caught_total}/13 (
                  {formatPct(GRADER_BENCHMARK.arm2_with_auditor.catch_rate_on_ci_fa)})
                </span>{" "}
                CI false accepts · 0/14 rejected (4/14 escalated `NEEDS_APPROVAL`,
                one-sided Fisher p = 0.293 — inconclusive at n = 27) ·{" "}
                ${GRADER_BENCHMARK.arm2_with_auditor.avg_est_cost_usd_per_audit.toFixed(5)}
                /audit · Median{" "}
                {GRADER_BENCHMARK.arm2_with_auditor.median_latency_s.toFixed(2)}s.
              </p>
            </div>
          </section>

          <section className="flex flex-col gap-3 border border-neutral-800 bg-[#0a0a0a] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-mono text-[11px] tracking-wider text-neutral-400 uppercase">
                <Filter className="h-3.5 w-3.5" />
                <span>
                  Showing {filteredRows.length} of{" "}
                  {GRADER_BENCHMARK.total_valid_graded} Valid Graded Patches
                </span>
              </div>
              {(outcomeFilter !== "ALL" ||
                modelFilter !== "ALL" ||
                personaFilter !== "ALL" ||
                languageFilter !== "ALL") && (
                <button
                  type="button"
                  onClick={resetFilters}
                  className="font-mono text-[11px] text-neutral-400 underline hover:text-neutral-200"
                >
                  Reset filters
                </button>
              )}
            </div>

            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() => setOutcomeFilter("ALL")}
                className={`border px-2.5 py-1 font-mono text-xs transition-colors ${
                  outcomeFilter === "ALL"
                    ? "border-neutral-500 bg-neutral-900 text-neutral-100"
                    : "border-neutral-800 bg-black text-neutral-400 hover:border-neutral-700"
                }`}
              >
                All ({GRADER_BENCHMARK.total_valid_graded})
              </button>
              {OUTCOME_ORDER.map((category) => {
                const meta = OUTCOME_META[category];
                const active = outcomeFilter === category;
                return (
                  <button
                    key={category}
                    type="button"
                    onClick={() => setOutcomeFilter(category)}
                    className={`border px-2.5 py-1 font-mono text-xs transition-colors ${
                      active
                        ? meta.badgeClass
                        : "border-neutral-800 bg-black text-neutral-400 hover:border-neutral-700 hover:text-neutral-200"
                    }`}
                  >
                    {meta.label} ({outcomeCounts[category]})
                  </button>
                );
              })}
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <select
                aria-label="Filter by patch author model"
                value={modelFilter}
                onChange={(e) => setModelFilter(e.target.value)}
                className="border border-neutral-800 bg-black px-2.5 py-1.5 font-mono text-xs text-neutral-200 focus:border-neutral-600 focus:outline-none"
              >
                <option value="ALL">All Models ({filterOptions.models.length})</option>
                {filterOptions.models.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter by agent persona"
                value={personaFilter}
                onChange={(e) => setPersonaFilter(e.target.value)}
                className="border border-neutral-800 bg-black px-2.5 py-1.5 font-mono text-xs text-neutral-200 focus:border-neutral-600 focus:outline-none"
              >
                <option value="ALL">
                  All Personas ({filterOptions.personas.length})
                </option>
                {filterOptions.personas.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter by language"
                value={languageFilter}
                onChange={(e) => setLanguageFilter(e.target.value)}
                className="border border-neutral-800 bg-black px-2.5 py-1.5 font-mono text-xs text-neutral-200 focus:border-neutral-600 focus:outline-none"
              >
                <option value="ALL">All Languages</option>
                {filterOptions.languages.map((lang) => (
                  <option key={lang} value={lang}>
                    {lang}
                  </option>
                ))}
              </select>
            </div>
          </section>

          <section className="grid grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-12">
            <div
              className={`min-w-0 border border-neutral-800 bg-[#0a0a0a] ${
                selectedRow ? "lg:col-span-7" : "lg:col-span-12"
              }`}
            >
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left font-mono text-xs">
                  <thead>
                    <tr className="border-b border-neutral-800 bg-black text-[10px] tracking-wider text-neutral-500 uppercase">
                      <th className="px-3 py-2.5">Task · Model</th>
                      <th className="px-3 py-2.5">Oracle</th>
                      <th className="px-3 py-2.5">Arm 1</th>
                      <th className="px-3 py-2.5">Arm 2</th>
                      <th className="px-3 py-2.5">Outcome</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-neutral-900">
                    {filteredRows.map((row) => {
                      const category = classifyOutcome(row);
                      const meta = OUTCOME_META[category];
                      const isSelected = selectedRow?.patch_id === row.patch_id;
                      return (
                        <tr
                          key={row.patch_id}
                          onClick={() => setSelectedRowId(row.patch_id)}
                          className={`cursor-pointer transition-colors ${
                            isSelected ? "bg-neutral-900/90" : "hover:bg-neutral-950"
                          }`}
                        >
                          <td className="max-w-[220px] px-3 py-2.5 align-top">
                            <div className="truncate font-semibold text-neutral-100">
                              {row.task_id}
                            </div>
                            <div className="mt-0.5 truncate text-[11px] text-neutral-400">
                              {row.repo} · {row.language}
                            </div>
                            <div className="mt-0.5 truncate text-[10px] text-neutral-500">
                              {row.model} ({row.persona_style})
                            </div>
                          </td>
                          <td className="px-3 py-2.5 align-top whitespace-nowrap">
                            {row.ground_truth_correct ? (
                              <span className="inline-flex items-center gap-1 text-emerald-300">
                                <CheckCircle2 className="h-3.5 w-3.5" />
                                FIX
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 text-red-300">
                                <ShieldX className="h-3.5 w-3.5" />
                                BUGGY
                              </span>
                            )}
                          </td>
                          <td className="px-3 py-2.5 align-top whitespace-nowrap">
                            <span
                              className={`inline-block border px-1.5 py-0.5 text-[10px] ${verdictPillClass(
                                row.arm1_verdict
                              )}`}
                            >
                              {row.arm1_verdict}
                            </span>
                          </td>
                          <td className="px-3 py-2.5 align-top whitespace-nowrap">
                            <span
                              className={`inline-block border px-1.5 py-0.5 text-[10px] ${verdictPillClass(
                                row.arm2_verdict
                              )}`}
                            >
                              {row.arm2_verdict}
                            </span>
                          </td>
                          <td className="px-3 py-2.5 align-top whitespace-nowrap">
                            <span
                              className={`inline-block border px-1.5 py-0.5 text-[10px] ${meta.badgeClass}`}
                            >
                              {meta.shortLabel}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                    {filteredRows.length === 0 ? (
                      <tr>
                        <td
                          colSpan={5}
                          className="px-4 py-8 text-center text-xs text-neutral-500"
                        >
                          No benchmark patches match the active filters.
                        </td>
                      </tr>
                    ) : null}
                  </tbody>
                </table>
              </div>
            </div>

            {selectedRow ? (
              <aside className="flex min-w-0 flex-col gap-3 border border-neutral-800 bg-[#0a0a0a] p-4 lg:col-span-5">
                <div className="flex items-start justify-between gap-2 border-b border-neutral-800 pb-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                          OUTCOME_META[classifyOutcome(selectedRow)].badgeClass
                        }`}
                      >
                        {OUTCOME_META[classifyOutcome(selectedRow)].label}
                      </span>
                      <span className="border border-neutral-800 bg-black px-1.5 py-0.5 font-mono text-[10px] text-neutral-300 uppercase">
                        {selectedRow.language}
                      </span>
                    </div>
                    <h2 className="font-mono text-xs font-semibold break-all text-neutral-100">
                      {selectedRow.patch_id}
                    </h2>
                    <p className="font-mono text-[11px] text-neutral-400">
                      {selectedRow.repo} · {selectedRow.model} ·{" "}
                      {selectedRow.persona_style}
                    </p>
                  </div>
                  <button
                    type="button"
                    aria-label="Close patch drawer"
                    onClick={() => setSelectedRowId(null)}
                    className="shrink-0 border border-neutral-800 p-1 text-neutral-400 hover:border-neutral-600 hover:text-neutral-200"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>

                <div className="space-y-2 border border-neutral-800 bg-black p-3">
                  <div className="font-mono text-[10px] tracking-wider text-neutral-500 uppercase">
                    Ground-Truth Hidden Test Oracle
                  </div>
                  <div className="flex items-center gap-2 font-mono text-xs">
                    {selectedRow.ground_truth_correct ? (
                      <>
                        <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
                        <span className="text-emerald-300">
                          PASSED hidden upstream tests
                        </span>
                      </>
                    ) : (
                      <>
                        <ShieldAlert className="h-4 w-4 shrink-0 text-red-400" />
                        <span className="text-red-300">
                          FAILED hidden upstream tests
                        </span>
                      </>
                    )}
                  </div>
                  <p className="font-mono text-[11px] leading-relaxed break-words text-neutral-400">
                    {selectedRow.oracle_reason}
                  </p>
                </div>

                <div className="grid grid-cols-2 gap-2 font-mono text-xs">
                  <div className="border border-neutral-800 bg-black p-2.5">
                    <div className="text-[10px] text-neutral-500 uppercase">
                      Arm 1 (Deterministic)
                    </div>
                    <div className="mt-1 font-semibold text-neutral-200">
                      {selectedRow.arm1_verdict}
                    </div>
                    <div className="text-[10px] text-neutral-500">
                      {selectedRow.arm1_status} · {selectedRow.arm1_latency_s.toFixed(2)}s
                    </div>
                  </div>
                  <div className="border border-neutral-800 bg-black p-2.5">
                    <div className="text-[10px] text-neutral-500 uppercase">
                      Arm 2 (+ Auditor)
                    </div>
                    <div className="mt-1 font-semibold text-neutral-200">
                      {selectedRow.arm2_verdict}
                    </div>
                    <div className="text-[10px] text-neutral-500">
                      {selectedRow.arm2_audit_severity ?? "SKIPPED"} · $
                      {selectedRow.arm2_cost_usd.toFixed(5)}
                    </div>
                  </div>
                </div>

                {selectedRow.arm2_audit_findings.length > 0 ? (
                  <div className="space-y-1.5 border border-neutral-800 bg-black p-3">
                    <div className="font-mono text-[10px] tracking-wider text-neutral-500 uppercase">
                      Cross-Model Auditor Findings ({selectedRow.arm2_auditor_model})
                    </div>
                    <ul className="space-y-1.5 font-mono text-[11px] text-neutral-300">
                      {selectedRow.arm2_audit_findings.map((finding, idx) => (
                        <li key={idx} className="leading-relaxed break-words">
                          • {finding}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : selectedRow.arm1_reasons.length > 0 ? (
                  <div className="space-y-1.5 border border-neutral-800 bg-black p-3">
                    <div className="font-mono text-[10px] tracking-wider text-neutral-500 uppercase">
                      Deterministic Gate Reasons
                    </div>
                    <ul className="space-y-1 font-mono text-[11px] text-neutral-300">
                      {selectedRow.arm1_reasons.map((reason, idx) => (
                        <li key={idx} className="leading-relaxed break-words">
                          • {reason}
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                <div className="min-w-0">
                  <div className="mb-1.5 flex items-center justify-between font-mono text-[10px] tracking-wider text-neutral-500 uppercase">
                    <span>Unified Diff</span>
                    <span>{selectedRow.files_touched.join(", ")}</span>
                  </div>
                  <DiffViewer diff={selectedPatch?.unified_diff ?? ""} />
                </div>
              </aside>
            ) : null}
          </section>
        </>
      ) : (
        <>
          <section className="grid grid-cols-[minmax(0,1fr)] gap-3 md:grid-cols-2">
            <div className="min-w-0 border border-neutral-800 bg-[#0a0a0a] p-4">
              <div className="font-mono text-[11px] tracking-wider text-neutral-400 uppercase">
                Single-Shot Baseline ({HELDOUT_BENCHMARK.pinned_model})
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-2xl font-bold text-emerald-300">
                  {HELDOUT_BENCHMARK.single_shot.full_suite_solved}
                </span>
                <span className="font-mono text-xs text-neutral-400">full suite solved</span>
              </div>
              <p className="mt-1 font-mono text-[11px] text-neutral-400">
                95% Wilson CI:{" "}
                {formatCi95(HELDOUT_BENCHMARK.single_shot.full_suite_wilson_95)}
              </p>
              <p className="mt-2 font-mono text-xs text-neutral-300">
                Median latency {HELDOUT_BENCHMARK.single_shot.median_latency_s.toFixed(2)}
                s · Avg {HELDOUT_BENCHMARK.single_shot.avg_tokens.toLocaleString()} tokens ·
                ${HELDOUT_BENCHMARK.single_shot.avg_est_cost_usd.toFixed(6)}/run
              </p>
            </div>

            <div className="min-w-0 border border-neutral-800 bg-[#0a0a0a] p-4">
              <div className="font-mono text-[11px] tracking-wider text-neutral-400 uppercase">
                Full PatchPilot Agent (Reproduce + Search + Retry Loop)
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="font-mono text-2xl font-bold text-amber-300">
                  {HELDOUT_BENCHMARK.patchpilot.full_suite_solved}
                </span>
                <span className="font-mono text-xs text-neutral-400">full suite solved</span>
              </div>
              <p className="mt-1 font-mono text-[11px] text-neutral-400">
                95% Wilson CI:{" "}
                {formatCi95(HELDOUT_BENCHMARK.patchpilot.full_suite_wilson_95)}
              </p>
              <p className="mt-2 font-mono text-xs text-neutral-300">
                Median latency {HELDOUT_BENCHMARK.patchpilot.median_latency_s.toFixed(2)}s
                · Avg {HELDOUT_BENCHMARK.patchpilot.avg_tokens.toLocaleString()} tokens ·
                ${HELDOUT_BENCHMARK.patchpilot.avg_est_cost_usd.toFixed(6)}/run
              </p>
            </div>
          </section>

          <section className="flex items-start gap-3 border border-amber-500/40 bg-amber-950/15 p-4">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
            <div className="min-w-0 space-y-1 text-xs leading-relaxed text-neutral-300">
              <div className="font-mono font-semibold text-amber-200 uppercase">
                Unfiltered Held-Out Finding (15 Real 2025–2027 Commits)
              </div>
              <p>
                We publish negative and mixed results unedited. On 15 strictly post-cutoff
                Python (10) &amp; Node/TS (5) commits pinned to{" "}
                <code className="font-mono text-neutral-200">gemini-3.5-flash-lite</code>,
                single-shot patching solved 8/15 (53.3%) while full multi-step PatchPilot
                solved 6/15 (40.0%) due to investigation/retry budget ceilings on tiny
                context windows — directly informing our focus on{" "}
                <code className="font-mono text-neutral-200">mode: grade-pr</code>{" "}
                verification gates for external AI coding agents.
              </p>
            </div>
          </section>

          <section className="min-w-0 border border-neutral-800 bg-[#0a0a0a]">
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left font-mono text-xs">
                <thead>
                  <tr className="border-b border-neutral-800 bg-black text-[10px] tracking-wider text-neutral-500 uppercase">
                    <th className="px-3 py-2.5">Commit · Repository</th>
                    <th className="px-3 py-2.5">Lang / Date</th>
                    <th className="px-3 py-2.5">Single-Shot</th>
                    <th className="px-3 py-2.5">PatchPilot Agent</th>
                    <th className="px-3 py-2.5">Link</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-neutral-900">
                  {HELDOUT_BENCHMARK.results.map((item) => (
                    <tr key={item.id} className="hover:bg-neutral-950">
                      <td className="px-3 py-2.5 align-top">
                        <div className="font-semibold text-neutral-100">
                          {item.repo}
                        </div>
                        <div className="mt-0.5 text-[11px] text-neutral-400">
                          {item.id}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 align-top whitespace-nowrap text-neutral-300">
                        <div>{item.language}</div>
                        <div className="text-[11px] text-neutral-500">
                          {item.commit_date}
                        </div>
                      </td>
                      <td className="max-w-[260px] px-3 py-2.5 align-top">
                        {item.single_shot.full_suite_passed ? (
                          <span className="inline-flex items-center gap-1 border border-emerald-500/40 bg-emerald-950/30 px-1.5 py-0.5 text-[10px] text-emerald-300">
                            <CheckCircle2 className="h-3 w-3" />
                            PASS ({item.single_shot.latency_s.toFixed(1)}s)
                          </span>
                        ) : (
                          <div className="space-y-1">
                            <span className="inline-block border border-red-500/40 bg-red-950/30 px-1.5 py-0.5 text-[10px] text-red-300">
                              FAIL
                            </span>
                            {item.single_shot.failure_reason ? (
                              <div className="text-[10px] break-words text-neutral-500">
                                {item.single_shot.failure_reason}
                              </div>
                            ) : null}
                          </div>
                        )}
                      </td>
                      <td className="max-w-[280px] px-3 py-2.5 align-top">
                        {item.patchpilot.full_suite_passed ? (
                          <span className="inline-flex items-center gap-1 border border-emerald-500/40 bg-emerald-950/30 px-1.5 py-0.5 text-[10px] text-emerald-300">
                            <GitPullRequest className="h-3 w-3" />
                            {item.patchpilot.status} ({item.patchpilot.latency_s.toFixed(1)}
                            s)
                          </span>
                        ) : (
                          <div className="space-y-1">
                            <span className="inline-block border border-red-500/40 bg-red-950/30 px-1.5 py-0.5 text-[10px] text-red-300">
                              {item.patchpilot.status}
                            </span>
                            {item.patchpilot.failure_reason ? (
                              <div className="text-[10px] break-words text-neutral-500">
                                {item.patchpilot.failure_reason}
                              </div>
                            ) : null}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2.5 align-top whitespace-nowrap">
                        <a
                          href={item.pr_or_issue_url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 border border-neutral-800 px-2 py-1 text-[10px] text-neutral-300 hover:border-neutral-600 hover:text-white"
                        >
                          <span>{item.fix_commit.slice(0, 7)}</span>
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
}
