"use client";

import { Check, Copy, GitBranch, X } from "lucide-react";
import { useState } from "react";

interface InstallActionModalProps {
  open: boolean;
  onClose: () => void;
}

const GRADE_PR_SNIPPET = `name: PatchPilot PR Gate

on: [pull_request]

permissions:
  contents: read
  pull-requests: write

jobs:
  verify-pr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - run: pip install -r requirements.txt pytest
      - uses: anurag-jaiswal-aj/patchpilot@v1
        with:
          mode: "grade-pr"
          github-token: \${{ github.token }}
          test-command: "pytest -q" # or "npx --no-install vitest run"
          regression-command: "pytest -q"`;

const WORKFLOW_SNIPPET = `name: CI

on: [push, pull_request]

permissions:
  contents: write
  pull-requests: write

jobs:
  test-and-remediate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - run: pip install -r requirements.txt pytest
      - run: pytest -q
      - if: failure()
        uses: anurag-jaiswal-aj/patchpilot@v1
        with:
          gemini-api-key: \${{ secrets.GEMINI_API_KEY }}
          groq-api-key: \${{ secrets.GROQ_API_KEY }}
          github-token: \${{ github.token }}
          test-command: "pytest -q"`;

const POLICY_SNIPPET = `max_files_touched: 3
max_lines_changed: 120
max_lines_deleted: 40
use_default_risk_rules: true
require_approval_paths:
  - "src/billing/**"
  - "src/auth/**"
forbidden_paths:
  - ".github/workflows/**"
  - "migrations/**"
max_retries: 3
flaky_check_runs: 2
enable_cross_model_audit: true
strict_audit: false`;

type SnippetTab = "grade-pr" | "workflow" | "policy";

export function InstallActionModal({ open, onClose }: InstallActionModalProps) {
  const [tab, setTab] = useState<SnippetTab>("grade-pr");
  const [copied, setCopied] = useState(false);

  if (!open) {
    return null;
  }

  const activeContent =
    tab === "grade-pr"
      ? GRADE_PR_SNIPPET
      : tab === "workflow"
        ? WORKFLOW_SNIPPET
        : POLICY_SNIPPET;
  const activeFilename =
    tab === "grade-pr"
      ? ".github/workflows/patchpilot-grade-pr.yml"
      : tab === "workflow"
        ? ".github/workflows/patchpilot.yml"
        : ".patchpilot.yml";

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeContent);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Install GitHub Action"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-3 sm:p-4"
    >
      <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto border border-neutral-700 bg-[#0a0a0a]">
        <div className="flex items-center justify-between border-b border-neutral-800 px-5 py-3.5">
          <div className="flex items-center gap-2">
            <GitBranch className="h-4 w-4 text-emerald-400" />
            <h2 className="font-mono text-xs font-semibold tracking-widest text-neutral-100 uppercase">
              Install GitHub Action
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="text-neutral-400 hover:text-neutral-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="p-5">
          <p className="font-mono text-[11px] leading-relaxed text-neutral-400">
            Drop PatchPilot into any Python or TypeScript/JS repo on GitHub — either as a
            deterministic pre-merge PR gate (<span className="text-neutral-200">mode: grade-pr</span>
            ) or an on-failure Draft PR repair loop.
          </p>

          <div className="mt-4 grid grid-cols-1 border border-neutral-800 sm:grid-cols-3">
            <button
              type="button"
              onClick={() => {
                setTab("grade-pr");
                setCopied(false);
              }}
              className={`px-3 py-2 font-mono text-[11px] uppercase transition-colors ${
                tab === "grade-pr"
                  ? "bg-neutral-100 text-black"
                  : "bg-black text-neutral-400 hover:text-neutral-200"
              }`}
            >
              PR Gate (grade-pr)
            </button>
            <button
              type="button"
              onClick={() => {
                setTab("workflow");
                setCopied(false);
              }}
              className={`border-t border-neutral-800 px-3 py-2 font-mono text-[11px] uppercase transition-colors sm:border-t-0 sm:border-l ${
                tab === "workflow"
                  ? "bg-neutral-100 text-black"
                  : "bg-black text-neutral-400 hover:text-neutral-200"
              }`}
            >
              Auto-Repair (CI failure)
            </button>
            <button
              type="button"
              onClick={() => {
                setTab("policy");
                setCopied(false);
              }}
              className={`border-t border-neutral-800 px-3 py-2 font-mono text-[11px] uppercase transition-colors sm:border-t-0 sm:border-l ${
                tab === "policy"
                  ? "bg-neutral-100 text-black"
                  : "bg-black text-neutral-400 hover:text-neutral-200"
              }`}
            >
              .patchpilot.yml (Optional)
            </button>
          </div>

          <div className="mt-3 border border-neutral-800 bg-black">
            <div className="flex items-center justify-between border-b border-neutral-800 px-3 py-1.5">
              <span className="font-mono text-[10px] text-neutral-500">{activeFilename}</span>
              <button
                type="button"
                onClick={() => void handleCopy()}
                className="inline-flex items-center gap-1 border border-neutral-700 px-2 py-0.5 font-mono text-[10px] text-neutral-200 hover:border-neutral-400"
              >
                {copied ? (
                  <>
                    <Check className="h-3 w-3 text-emerald-400" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" />
                    Copy
                  </>
                )}
              </button>
            </div>
            <pre className="max-h-80 overflow-auto p-4 font-mono text-[11px] leading-relaxed text-neutral-200">
              <code>{activeContent}</code>
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}
