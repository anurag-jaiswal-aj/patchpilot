"use client";

import {
  Check,
  Copy,
  ExternalLink,
  Fingerprint,
  KeyRound,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import type { ProofBundle } from "@/lib/types";

interface ProofCardProps {
  bundle: ProofBundle | null;
  visible: boolean;
  runId?: string;
}

const SEVERITY_STYLES: Record<"LOW" | "MEDIUM" | "HIGH", string> = {
  LOW: "border-emerald-500/40 bg-emerald-950/30 text-emerald-300",
  MEDIUM: "border-amber-500/50 bg-amber-950/30 text-amber-300",
  HIGH: "border-red-500/60 bg-red-950/40 text-red-300",
};

export function ProofCard({ bundle, visible, runId }: ProofCardProps) {
  const [copied, setCopied] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);

  const handleCopyText = async (text: string, onDone: (value: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(text);
      onDone(true);
      setTimeout(() => onDone(false), 1800);
    } catch {
      onDone(false);
    }
  };

  const handleCopySha = async () => {
    if (!bundle) {
      return;
    }
    await handleCopyText(bundle.bundle_sha256, setCopied);
  };

  return (
    <section className="border border-neutral-800 bg-[#0a0a0a]">
      <div className="flex items-center justify-between border-b border-neutral-800 px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Fingerprint className="h-3.5 w-3.5 text-emerald-400" />
          <h3 className="font-mono text-[11px] font-semibold tracking-widest text-neutral-200 uppercase">
            Proof Bundle
          </h3>
        </div>
        {visible && bundle ? (
          <button
            type="button"
            onClick={() => void handleCopySha()}
            title={bundle.bundle_sha256}
            className="inline-flex items-center gap-1 border border-neutral-700 bg-black px-1.5 py-0.5 font-mono text-[10px] text-neutral-300 hover:border-neutral-500 hover:text-neutral-100"
          >
            {copied ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" />
                COPIED
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                {bundle.bundle_sha256.slice(0, 12)}
              </>
            )}
          </button>
        ) : null}
      </div>

      <div className="p-4 font-mono text-[11px]">
        {!visible ? (
          <p className="text-neutral-500">
            Cryptographic proof bundle is sealed at `risk_gate`. Scrub forward to inspect.
          </p>
        ) : !bundle ? (
          <p className="text-neutral-500">No proof bundle attached to this run.</p>
        ) : (
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-2 border border-neutral-800 bg-black p-2.5">
              <div>
                <div className="text-[9px] text-neutral-500 uppercase">Sandbox</div>
                <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-neutral-100">
                  <span>{bundle.reproduction.sandbox_provider}</span>
                  <span
                    className={`border px-1 py-0 text-[9px] uppercase ${
                      bundle.reproduction.network_disabled
                        ? "border-emerald-500/40 text-emerald-300"
                        : "border-amber-500/40 text-amber-300"
                    }`}
                  >
                    {bundle.reproduction.network_disabled ? "net=off" : "net=on"}
                  </span>
                  {bundle.reproduction.isolation_mode ? (
                    <span className="border border-neutral-700 px-1 py-0 text-[9px] text-neutral-300">
                      {bundle.reproduction.isolation_mode}
                    </span>
                  ) : null}
                </div>
              </div>
              <div className="border-l border-neutral-800 pl-2.5">
                <div className="text-[9px] text-neutral-500 uppercase">Flaky Guard</div>
                <div className="mt-0.5 text-neutral-100 tabular-nums">
                  {bundle.reproduction.flaky_checks_passed} confirm
                  {bundle.reproduction.flaky_checks_passed === 1 ? "" : "s"}
                </div>
              </div>
              {bundle.reproduction.language ? (
                <div className="col-span-2 flex items-center justify-between border-t border-neutral-900 pt-1.5">
                  <span className="text-[9px] text-neutral-500 uppercase">Runtime</span>
                  <span className="border border-neutral-700 px-1.5 py-0 text-[9px] text-neutral-200 uppercase">
                    {bundle.reproduction.language === "node" ? "NODE · TS/JS" : "PYTHON"}
                  </span>
                </div>
              ) : null}
            </div>

            {(bundle.reproduction.deps_installed &&
              bundle.reproduction.deps_installed.length > 0) ||
            (bundle.reproduction.deps_skipped && bundle.reproduction.deps_skipped.length > 0) ? (
              <div className="space-y-1.5 border border-neutral-800 bg-black p-2.5">
                {bundle.reproduction.deps_installed &&
                bundle.reproduction.deps_installed.length > 0 ? (
                  <div className="break-words whitespace-normal text-[10px] leading-relaxed text-neutral-200">
                    <span className="text-neutral-500">
                      Quarantined Deps
                      {bundle.reproduction.language === "node"
                        ? " (--ignore-scripts)"
                        : bundle.reproduction.deps_binary_only
                          ? " (wheels only)"
                          : ""}
                      :{" "}
                    </span>
                    {bundle.reproduction.deps_installed.join(", ")}
                  </div>
                ) : null}
                {bundle.reproduction.deps_skipped && bundle.reproduction.deps_skipped.length > 0 ? (
                  <div className="break-words whitespace-normal text-[10px] leading-relaxed text-neutral-500">
                    <span>Skipped Deps: </span>
                    {bundle.reproduction.deps_skipped.join(", ")}
                  </div>
                ) : null}
              </div>
            ) : null}

            <div className="border border-neutral-800 bg-black p-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[9px] text-neutral-500 uppercase">Policy</span>
                <span className="text-[10px] text-neutral-400">
                  sha {bundle.policy.policy_sha256.slice(0, 12)}
                </span>
              </div>
              <div className="mt-1 flex items-center justify-between">
                <span className="border border-neutral-700 px-1.5 py-0.5 text-[10px] text-neutral-200">
                  {bundle.policy.source}
                </span>
                <span className="text-[10px] text-neutral-500">
                  diff {bundle.verification.diff_sha256.slice(0, 12)}
                </span>
              </div>
            </div>

            <div className="border border-neutral-800 bg-black p-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  {bundle.audit.skipped ? (
                    <ShieldAlert className="h-3 w-3 text-neutral-400" />
                  ) : bundle.audit.approved && bundle.audit.severity !== "HIGH" ? (
                    <ShieldCheck className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <ShieldAlert className="h-3 w-3 text-amber-400" />
                  )}
                  <span className="text-[9px] text-neutral-500 uppercase">Cross-Model Audit</span>
                </div>
                <span
                  className={`border px-1 py-0 text-[9px] uppercase ${
                    bundle.audit.skipped
                      ? "border-neutral-700 text-neutral-400"
                      : SEVERITY_STYLES[bundle.audit.severity]
                  }`}
                >
                  {bundle.audit.skipped
                    ? "SKIPPED"
                    : `${bundle.audit.approved ? "APPROVED" : "FLAGGED"} · ${bundle.audit.severity}`}
                </span>
              </div>
              <div className="mt-1 break-words whitespace-normal text-[10px] leading-relaxed text-neutral-400">
                {bundle.audit.skipped
                  ? (bundle.audit.skip_reason ?? "Auditor unavailable")
                  : `${bundle.audit.auditor_provider}/${bundle.audit.auditor_model}`}
              </div>
              {bundle.audit.findings.length > 0 ? (
                <ul className="mt-2 space-y-1 border-t border-neutral-900 pt-2 text-[10px] text-amber-200">
                  {bundle.audit.findings.map((finding) => (
                    <li key={finding} className="break-words whitespace-normal leading-relaxed">
                      • {finding}
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>

            <div className="grid grid-cols-2 gap-x-3 gap-y-1.5 border border-neutral-800 bg-black p-2.5 text-[10px] tabular-nums">
              <div className="flex justify-between">
                <span className="text-neutral-500">Steps</span>
                <span className="text-neutral-200">
                  {bundle.budget.steps_used}/{bundle.budget.max_steps}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-neutral-500">Retries</span>
                <span className="text-neutral-200">{bundle.budget.patch_attempts}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-neutral-500">Elapsed</span>
                <span className="text-neutral-200">{bundle.budget.elapsed_seconds.toFixed(2)}s</span>
              </div>
              <div className="flex justify-between">
                <span className="text-neutral-500">Ref. Cost</span>
                <span className="text-neutral-200">
                  ${bundle.budget.estimated_cost_usd.toFixed(6)}
                </span>
              </div>
              <div className="col-span-2 flex justify-between border-t border-neutral-900 pt-1.5">
                <span className="text-neutral-500">Total Tokens</span>
                <span className="text-neutral-200">
                  {bundle.budget.total_input_tokens} in / {bundle.budget.total_output_tokens} out
                </span>
              </div>
            </div>

            {bundle.signature ? (
              <div className="border border-emerald-500/30 bg-black p-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <KeyRound className="h-3 w-3 text-emerald-400" />
                    <span className="text-[9px] text-neutral-500 uppercase">
                      Cryptographic Attestation
                    </span>
                  </div>
                  <span className="border border-emerald-500/40 px-1 py-0 text-[9px] text-emerald-300 uppercase">
                    {bundle.signature.algorithm}
                  </span>
                </div>
                <div className="mt-1 break-words whitespace-normal text-[10px] leading-relaxed text-neutral-200">
                  Ed25519 · key <span className="text-emerald-300">{bundle.signature.key_id}</span>
                </div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    aria-label="Copy verify-proof CLI command"
                    title={`uv run python -m cli verify-proof proof.json --public-key ${bundle.signature?.public_key ?? ""}`}
                    onClick={() =>
                      void handleCopyText(
                        `uv run python -m cli verify-proof proof.json --public-key ${bundle.signature?.public_key ?? ""}`,
                        setCopiedCmd
                      )
                    }
                    className="inline-flex items-center gap-1 border border-neutral-700 bg-[#0a0a0a] px-1.5 py-0.5 text-[9px] text-neutral-300 hover:border-neutral-500 hover:text-neutral-100"
                  >
                    {copiedCmd ? (
                      <>
                        <Check className="h-2.5 w-2.5 text-emerald-400" />
                        CMD COPIED
                      </>
                    ) : (
                      <>
                        <Copy className="h-2.5 w-2.5" />
                        Copy verify-proof
                      </>
                    )}
                  </button>
                  <Link
                    href={runId ? `/verify?runId=${encodeURIComponent(runId)}` : "/verify"}
                    className="inline-flex items-center gap-1 border border-emerald-500/40 bg-emerald-950/30 px-1.5 py-0.5 text-[9px] text-emerald-300 hover:border-emerald-400 hover:text-emerald-200"
                  >
                    <ExternalLink className="h-2.5 w-2.5" />
                    Verify in Browser
                  </Link>
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopyText(bundle.signature?.public_key ?? "", setCopiedKey)
                    }
                    className="inline-flex items-center gap-1 border border-neutral-700 bg-[#0a0a0a] px-1.5 py-0.5 text-[9px] text-neutral-300 hover:border-neutral-500 hover:text-neutral-100"
                  >
                    {copiedKey ? (
                      <>
                        <Check className="h-2.5 w-2.5 text-emerald-400" />
                        KEY COPIED
                      </>
                    ) : (
                      <>
                        <Copy className="h-2.5 w-2.5" />
                        Copy pubkey
                      </>
                    )}
                  </button>
                </div>
              </div>
            ) : null}
          </div>
        )}
      </div>
    </section>
  );
}
