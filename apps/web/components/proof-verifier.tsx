"use client";

import {
  AlertTriangle,
  CheckCircle2,
  FileWarning,
  KeyRound,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Zap,
} from "lucide-react";
import { useSearchParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  fetchPublicKey,
  fetchRunDetailText,
  fetchRuns,
  isAbortError,
} from "@/lib/api";
import {
  extractRunProofBundleJson,
  OFFLINE_SIGNED_PRESET,
  tamperOneByte,
  verifyProofBundleClient,
  type VerifyReport,
} from "@/lib/proof-verify";
import type { RunSummary } from "@/lib/types";

interface LoadedSourceMeta {
  id: string;
  label: string;
  kind: "preset" | "live" | "custom";
}

function verdictBannerStyle(report: VerifyReport | null): string {
  if (!report) return "border-neutral-800 bg-[#0a0a0a] text-neutral-300";
  if (report.verdict === "VALID" && !report.usedEmbeddedKey) {
    return "border-emerald-500/60 bg-emerald-950/30 text-emerald-200";
  }
  if (report.verdict === "VALID" && report.usedEmbeddedKey) {
    return "border-amber-500/60 bg-amber-950/30 text-amber-200";
  }
  if (report.verdict === "UNTRUSTED_KEY" || report.verdict === "UNSIGNED") {
    return "border-amber-500/60 bg-amber-950/30 text-amber-200";
  }
  return "border-red-500/60 bg-red-950/30 text-red-200";
}

function renderVerdictIcon(report: VerifyReport | null) {
  if (!report) return <KeyRound className="h-5 w-5 shrink-0 text-neutral-400" />;
  if (report.verdict === "VALID" && !report.usedEmbeddedKey) {
    return <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-400" />;
  }
  if (
    report.verdict === "VALID" ||
    report.verdict === "UNTRUSTED_KEY" ||
    report.verdict === "UNSIGNED"
  ) {
    return <ShieldAlert className="h-5 w-5 shrink-0 text-amber-400" />;
  }
  return <ShieldX className="h-5 w-5 shrink-0 text-red-400" />;
}

export function ProofVerifier() {
  const searchParams = useSearchParams();
  const initialRunIdParam = searchParams.get("runId");

  const [apiState, setApiState] = useState<"checking" | "online" | "offline">("checking");
  const [liveRuns, setLiveRuns] = useState<RunSummary[]>([]);
  const [serverPublicKey, setServerPublicKey] = useState<string>(
    OFFLINE_SIGNED_PRESET.pinnedPublicKey
  );
  const [serverKeyId, setServerKeyId] = useState<string | null>("d84381779560");

  const [selectedRunId, setSelectedRunId] = useState<string>(
    initialRunIdParam ?? OFFLINE_SIGNED_PRESET.id
  );
  const [sourceMeta, setSourceMeta] = useState<LoadedSourceMeta>({
    id: OFFLINE_SIGNED_PRESET.id,
    label: OFFLINE_SIGNED_PRESET.label,
    kind: "preset",
  });

  const [originalJson, setOriginalJson] = useState<string>(OFFLINE_SIGNED_PRESET.rawJson);
  const [bundleJson, setBundleJson] = useState<string>(OFFLINE_SIGNED_PRESET.rawJson);
  const [pinnedKey, setPinnedKey] = useState<string>(OFFLINE_SIGNED_PRESET.pinnedPublicKey);
  const [allowEmbeddedKey, setAllowEmbeddedKey] = useState<boolean>(false);

  const [tamperNote, setTamperNote] = useState<string | null>(null);
  const [loadingRun, setLoadingRun] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [report, setReport] = useState<VerifyReport | null>(null);

  const loadLiveRunById = useCallback(async (runId: string, signal?: AbortSignal) => {
    setLoadingRun(true);
    setLoadError(null);
    try {
      const rawResponse = await fetchRunDetailText(runId, signal);
      if (signal?.aborted) return;
      const extracted = extractRunProofBundleJson(rawResponse);
      if (!extracted) {
        setLoadError(`Run ${runId.slice(0, 8)} does not contain a ProofBundle yet.`);
        return;
      }
      setOriginalJson(extracted);
      setBundleJson(extracted);
      setTamperNote(null);
      setSourceMeta({
        id: runId,
        label: `Live Run ${runId.slice(0, 8)}`,
        kind: "live",
      });
    } catch (err: unknown) {
      if (isAbortError(err) || signal?.aborted) return;
      setLoadError(
        err instanceof Error ? err.message : `Failed to load run ${runId.slice(0, 8)}`
      );
    } finally {
      if (!signal?.aborted) {
        setLoadingRun(false);
      }
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const bootstrap = async () => {
      try {
        const [pkInfo, runs] = await Promise.all([
          fetchPublicKey(controller.signal),
          fetchRuns(30, controller.signal),
        ]);
        if (controller.signal.aborted) return;
        setApiState("online");
        if (pkInfo.configured && pkInfo.public_key) {
          setServerPublicKey(pkInfo.public_key);
          setServerKeyId(pkInfo.key_id);
          setPinnedKey(pkInfo.public_key);
        }
        const completed = runs.filter(
          (r) =>
            r.status !== "QUEUED" &&
            r.status !== "RUNNING" &&
            r.status !== "REPRODUCTION_FAILED"
        );
        setLiveRuns(completed.length > 0 ? completed : runs);

        const targetId =
          initialRunIdParam && runs.some((r) => r.id === initialRunIdParam)
            ? initialRunIdParam
            : runs.find((r) => r.id.startsWith("ff539495"))?.id ??
              completed[0]?.id ??
              null;
        if (targetId) {
          setSelectedRunId(targetId);
          await loadLiveRunById(targetId, controller.signal);
        }
      } catch (err: unknown) {
        if (isAbortError(err) || controller.signal.aborted) return;
        setApiState("offline");
      }
    };
    void bootstrap();
    return () => controller.abort();
  }, [initialRunIdParam, loadLiveRunById]);

  useEffect(() => {
    let active = true;
    const runVerify = async () => {
      const result = await verifyProofBundleClient(bundleJson, {
        pinnedPublicKeyB64: pinnedKey,
        allowEmbeddedKey,
      });
      if (active) {
        setReport(result);
      }
    };
    void runVerify();
    return () => {
      active = false;
    };
  }, [bundleJson, pinnedKey, allowEmbeddedKey]);

  const handleSelectRun = (nextId: string) => {
    setSelectedRunId(nextId);
    setLoadError(null);
    if (nextId === OFFLINE_SIGNED_PRESET.id && apiState !== "online") {
      setOriginalJson(OFFLINE_SIGNED_PRESET.rawJson);
      setBundleJson(OFFLINE_SIGNED_PRESET.rawJson);
      setPinnedKey(OFFLINE_SIGNED_PRESET.pinnedPublicKey);
      setTamperNote(null);
      setSourceMeta({
        id: OFFLINE_SIGNED_PRESET.id,
        label: OFFLINE_SIGNED_PRESET.label,
        kind: "preset",
      });
      return;
    }
    if (nextId === "__preset_ff539495") {
      setOriginalJson(OFFLINE_SIGNED_PRESET.rawJson);
      setBundleJson(OFFLINE_SIGNED_PRESET.rawJson);
      setPinnedKey(OFFLINE_SIGNED_PRESET.pinnedPublicKey);
      setTamperNote(null);
      setSourceMeta({
        id: OFFLINE_SIGNED_PRESET.id,
        label: OFFLINE_SIGNED_PRESET.label,
        kind: "preset",
      });
      return;
    }
    void loadLiveRunById(nextId);
  };

  const handleTamper = () => {
    try {
      const { tamperedJson, description } = tamperOneByte(bundleJson);
      setBundleJson(tamperedJson);
      setTamperNote(description);
      setLoadError(null);
    } catch (err: unknown) {
      setLoadError(err instanceof Error ? err.message : "Could not tamper payload");
    }
  };

  const handleRestore = () => {
    setBundleJson(originalJson);
    setTamperNote(null);
    setLoadError(null);
  };

  const selectableRuns = useMemo(() => {
    const items: Array<{ id: string; label: string }> = [
      {
        id: "__preset_ff539495",
        label: "Built-in Signed Sample · ff539495 (patchpilot-action-demo)",
      },
    ];
    for (const run of liveRuns) {
      const target = run.repo_url
        ? run.repo_url.replace("https://github.com/", "")
        : run.fixture_id ?? "run";
      items.push({
        id: run.id,
        label: `Live · ${run.id.slice(0, 8)} · ${target} [${run.status}]`,
      });
    }
    return items;
  }, [liveRuns]);

  const verdictLabel = useMemo(() => {
    if (!report) return "CHECKING";
    if (report.verdict === "VALID" && report.usedEmbeddedKey) {
      return "SELF-SIGNED (UNTRUSTED KEY)";
    }
    if (report.verdict === "UNTRUSTED_KEY") return "PINNED KEY REQUIRED";
    return report.verdict;
  }, [report]);

  return (
    <div className="mx-auto flex w-full max-w-7xl flex-col gap-4 px-4 py-5 sm:px-6">
      <header className="flex flex-col justify-between gap-3 border border-neutral-800 bg-[#0a0a0a] p-4 sm:flex-row sm:items-center">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="font-mono text-sm font-semibold tracking-wider text-neutral-100 uppercase sm:text-base">
              Cryptographic ProofBundle Verifier
            </h1>
            <span
              className={`border px-1.5 py-0.5 font-mono text-[10px] uppercase ${
                apiState === "online"
                  ? "border-emerald-500/40 bg-emerald-950/30 text-emerald-300"
                  : "border-neutral-700 bg-neutral-900 text-neutral-400"
              }`}
            >
              {apiState === "online"
                ? `LIVE API · KEY ${serverKeyId ?? "ED25519"}`
                : apiState === "checking"
                  ? "PROBING API"
                  : "OFFLINE PRESET MODE"}
            </span>
          </div>
          <p className="text-xs leading-relaxed text-neutral-400">
            100% client-side verification using WebCrypto SHA-256 over Python-canonical JSON
            (<code className="font-mono text-neutral-300">sort_keys=True</code>,{" "}
            <code className="font-mono text-neutral-300">ensure_ascii=True</code>) and{" "}
            <code className="font-mono text-neutral-300">@noble/ed25519</code>. No data leaves
            your browser.
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleTamper}
            className="inline-flex items-center gap-1.5 border border-red-500/50 bg-red-950/30 px-3 py-1.5 font-mono text-xs font-medium text-red-200 transition-colors hover:border-red-400 hover:bg-red-950/50"
          >
            <Zap className="h-3.5 w-3.5" />
            Tamper 1 Byte (Simulate Forgery)
          </button>
          <button
            type="button"
            onClick={handleRestore}
            disabled={bundleJson === originalJson && !tamperNote}
            className="inline-flex items-center gap-1.5 border border-neutral-700 bg-neutral-950 px-3 py-1.5 font-mono text-xs text-neutral-200 transition-colors hover:border-neutral-500 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Restore
          </button>
        </div>
      </header>

      <section className="grid grid-cols-[minmax(0,1fr)] gap-4 border border-neutral-800 bg-[#0a0a0a] p-4 lg:grid-cols-2">
        <div className="min-w-0 space-y-1.5">
          <label
            htmlFor="proof-run-select"
            className="block font-mono text-[11px] tracking-wider text-neutral-400 uppercase"
          >
            ProofBundle Source ({sourceMeta.kind})
          </label>
          <div className="flex items-center gap-2">
            <select
              id="proof-run-select"
              value={
                selectableRuns.some((item) => item.id === selectedRunId)
                  ? selectedRunId
                  : "__preset_ff539495"
              }
              onChange={(e) => handleSelectRun(e.target.value)}
              className="min-w-0 flex-1 border border-neutral-800 bg-black px-2.5 py-2 font-mono text-xs text-neutral-100 focus:border-neutral-500 focus:outline-none"
            >
              {selectableRuns.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
            {loadingRun ? (
              <RefreshCw className="h-4 w-4 shrink-0 animate-spin text-neutral-400" />
            ) : null}
          </div>
          {loadError ? (
            <p className="font-mono text-xs text-red-300">{loadError}</p>
          ) : null}
        </div>

        <div className="min-w-0 space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label
              htmlFor="pinned-pubkey-input"
              className="font-mono text-[11px] tracking-wider text-neutral-400 uppercase"
            >
              Pinned Ed25519 Public Key (Base64)
            </label>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setPinnedKey(serverPublicKey)}
                className="font-mono text-[11px] text-emerald-400 hover:text-emerald-300"
              >
                Use Pinned Key
              </button>
              <button
                type="button"
                onClick={() => setPinnedKey("")}
                className="font-mono text-[11px] text-neutral-400 hover:text-neutral-200"
              >
                Clear Key
              </button>
            </div>
          </div>
          <input
            id="pinned-pubkey-input"
            type="text"
            value={pinnedKey}
            onChange={(e) => setPinnedKey(e.target.value)}
            placeholder="Base64 Ed25519 public key (from GET /api/public-key)"
            className="w-full border border-neutral-800 bg-black px-2.5 py-2 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-500 focus:outline-none"
          />
          <label className="flex cursor-pointer items-center gap-2 pt-0.5 text-xs text-neutral-400">
            <input
              type="checkbox"
              checked={allowEmbeddedKey}
              onChange={(e) => setAllowEmbeddedKey(e.target.checked)}
              className="h-3.5 w-3.5 accent-amber-500"
            />
            <span>
              Allow untrusted embedded self-signed key when pinned key is blank (debug only)
            </span>
          </label>
        </div>
      </section>

      <section className="grid grid-cols-[minmax(0,1fr)] gap-4 lg:grid-cols-12">
        <div className="flex min-w-0 flex-col gap-3 lg:col-span-6">
          <div className="flex flex-col border border-neutral-800 bg-[#0a0a0a]">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-neutral-800 px-3 py-2">
              <span className="font-mono text-[11px] tracking-wider text-neutral-400 uppercase">
                ProofBundle JSON Payload
              </span>
              <span className="font-mono text-[11px] text-neutral-500">
                {new TextEncoder().encode(bundleJson).byteLength} bytes
              </span>
            </div>
            {tamperNote ? (
              <div className="flex items-start gap-2 border-b border-red-500/40 bg-red-950/30 px-3 py-2 font-mono text-xs text-red-200">
                <FileWarning className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
                <span className="min-w-0 break-words">{tamperNote}</span>
              </div>
            ) : null}
            <textarea
              aria-label="ProofBundle JSON Payload"
              value={bundleJson}
              onChange={(e) => {
                setBundleJson(e.target.value);
                setSourceMeta({
                  id: "custom",
                  label: "Custom JSON input",
                  kind: "custom",
                });
              }}
              spellCheck={false}
              rows={24}
              className="w-full resize-y bg-black p-3 font-mono text-xs leading-relaxed text-neutral-200 focus:outline-none"
            />
          </div>

          {report?.canonicalJson ? (
            <details className="border border-neutral-800 bg-[#0a0a0a]">
              <summary className="cursor-pointer px-3 py-2 font-mono text-xs text-neutral-300 hover:bg-neutral-950">
                Canonical Payload Inspected ({report.canonicalByteLength} UTF-8 bytes)
              </summary>
              <pre className="max-h-48 overflow-auto border-t border-neutral-800 bg-black p-3 font-mono text-[11px] break-all whitespace-pre-wrap text-neutral-400">
                {report.canonicalJson}
              </pre>
            </details>
          ) : null}
        </div>

        <div className="flex min-w-0 flex-col gap-3 lg:col-span-6">
          <div className={`border p-4 ${verdictBannerStyle(report)}`}>
            <div className="flex items-start gap-3">
              {renderVerdictIcon(report)}
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm font-bold tracking-wider uppercase">
                    {verdictLabel}
                  </span>
                  {report?.computedKeyId ? (
                    <span className="border border-current/30 px-1.5 py-0.5 font-mono text-[10px]">
                      KEY {report.computedKeyId}
                    </span>
                  ) : null}
                  {report?.usedEmbeddedKey ? (
                    <span className="border border-amber-500/60 bg-amber-950/60 px-1.5 py-0.5 font-mono text-[10px] text-amber-200">
                      EMBEDDED KEY UNTRUSTED
                    </span>
                  ) : null}
                </div>
                <p className="text-xs leading-relaxed opacity-95">
                  {report?.summary ?? "Computing canonical SHA-256 and Ed25519 signature..."}
                </p>
              </div>
            </div>
          </div>

          <div className="border border-neutral-800 bg-[#0a0a0a] p-4">
            <h2 className="mb-3 font-mono text-[11px] tracking-wider text-neutral-400 uppercase">
              Digest Comparison
            </h2>
            <dl className="space-y-2.5 font-mono text-xs">
              <div className="space-y-0.5">
                <dt className="text-[11px] text-neutral-500">Declared bundle_sha256</dt>
                <dd className="break-all text-neutral-200">
                  {report?.declaredSha256 ?? "—"}
                </dd>
              </div>
              <div className="space-y-0.5">
                <dt className="text-[11px] text-neutral-500">
                  Computed canonical SHA-256
                </dt>
                <dd
                  className={`break-all ${
                    report?.hashMatches ? "text-emerald-300" : "text-red-300"
                  }`}
                >
                  {report?.computedSha256 ?? "—"}
                </dd>
              </div>
              {report?.signatureMeta ? (
                <div className="grid grid-cols-1 gap-2 border-t border-neutral-800 pt-2.5 sm:grid-cols-2">
                  <div>
                    <dt className="text-[11px] text-neutral-500">Embedded key_id</dt>
                    <dd className="text-neutral-200">
                      {report.signatureMeta.keyId ?? "—"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[11px] text-neutral-500">Signed At</dt>
                    <dd className="break-all text-neutral-200">
                      {report.signatureMeta.signedAt ?? "—"}
                    </dd>
                  </div>
                </div>
              ) : null}
            </dl>
          </div>

          <div className="border border-neutral-800 bg-[#0a0a0a] p-4">
            <h2 className="mb-3 font-mono text-[11px] tracking-wider text-neutral-400 uppercase">
              Verification Steps
            </h2>
            <ul className="space-y-2.5">
              {(report?.checks ?? []).map((item) => (
                <li
                  key={item.label}
                  className="flex items-start gap-2.5 border border-neutral-800/80 bg-black p-2.5"
                >
                  {item.ok ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  ) : item.label.includes("pinning") && allowEmbeddedKey ? (
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  ) : (
                    <ShieldX className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                  )}
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="font-mono text-xs font-medium text-neutral-200">
                      {item.label}
                    </div>
                    <div className="font-mono text-[11px] break-all text-neutral-400">
                      {item.detail}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          </div>

          <div className="border border-neutral-800 bg-[#0a0a0a] p-3">
            <div className="mb-1 font-mono text-[11px] tracking-wider text-neutral-400 uppercase">
              Independent CLI Parity
            </div>
            <pre className="overflow-x-auto bg-black p-2 font-mono text-[11px] text-neutral-300">
              {`uv run python -m cli verify-proof proof.json --public-key "${pinnedKey || serverPublicKey}"`}
            </pre>
          </div>
        </div>
      </section>
    </div>
  );
}
