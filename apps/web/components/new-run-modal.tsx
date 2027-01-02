"use client";

import { Lock, Play, X } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, createRun, fetchFixtures } from "@/lib/api";
import { getStoredApiToken, setStoredApiToken } from "@/lib/config";
import type { FixtureInfo, RunRecord } from "@/lib/types";

interface NewRunModalProps {
  open: boolean;
  publicByokEnabled: boolean;
  onClose: () => void;
  onCreated: (run: RunRecord) => void;
  onOpenInstallAction: () => void;
  onOpenReplay: () => void;
}

type RunTab = "repo" | "fixture";

export function NewRunModal({
  open,
  publicByokEnabled,
  onClose,
  onCreated,
  onOpenInstallAction,
  onOpenReplay,
}: NewRunModalProps) {
  const [tab, setTab] = useState<RunTab>("repo");
  const [fixtures, setFixtures] = useState<FixtureInfo[]>([]);
  const [fixture, setFixture] = useState("");
  const [repoUrl, setRepoUrl] = useState("");
  const [gitRef, setGitRef] = useState("");
  const [testCommand, setTestCommand] = useState("");
  const [hybrid, setHybrid] = useState(false);
  const [flakyCheck, setFlakyCheck] = useState(true);
  const [force, setForce] = useState(false);
  const [token, setToken] = useState("");
  // BYOK keys stay strictly in React memory — never persisted to localStorage or sessionStorage.
  const [geminiApiKey, setGeminiApiKey] = useState("");
  const [groqApiKey, setGroqApiKey] = useState("");
  const [loadingFixtures, setLoadingFixtures] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      setTab("repo");
      setGeminiApiKey("");
      setGroqApiKey("");
      return;
    }
    setToken(getStoredApiToken());
    setError(null);
    setLoadingFixtures(true);
    let cancelled = false;

    fetchFixtures()
      .then((list) => {
        if (cancelled) {
          return;
        }
        setFixtures(list);
        const first = list[0];
        if (first) {
          setFixture((prev) =>
            prev && list.some((f) => f.fixture_id === prev) ? prev : first.fixture_id
          );
        }
      })
      .catch((err: unknown) => {
        if (cancelled) {
          return;
        }
        setError(err instanceof Error ? err.message : "Failed to load fixtures");
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingFixtures(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [open]);

  if (!open) {
    return null;
  }

  const selectedMeta = fixtures.find((item) => item.fixture_id === fixture) ?? null;

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitting) {
      return;
    }
    if (tab === "fixture" && !fixture) {
      return;
    }
    if (tab === "repo" && !repoUrl.trim()) {
      setError("Enter a public GitHub repository URL or owner/repo.");
      return;
    }

    setSubmitting(true);
    setError(null);
    setStoredApiToken(token);

    try {
      const created =
        tab === "repo"
          ? await createRun({
              repo_url: repoUrl.trim(),
              ref: gitRef.trim() || null,
              test_command: testCommand.trim() || undefined,
              flaky_check: flakyCheck,
              force,
              geminiApiKey: geminiApiKey.trim() || undefined,
              groqApiKey: groqApiKey.trim() || undefined,
              token,
            })
          : await createRun({
              fixture,
              hybrid,
              flaky_check: flakyCheck,
              force,
              geminiApiKey: geminiApiKey.trim() || undefined,
              groqApiKey: groqApiKey.trim() || undefined,
              token,
            });
      setGeminiApiKey("");
      setGroqApiKey("");
      onCreated(created);
      onClose();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        setError(
          publicByokEnabled
            ? "Unauthorized (401): provide a valid Bearer token or X-Gemini-Api-Key."
            : "Unauthorized (401): anonymous runs are disabled; enter PATCHPILOT_API_TOKEN."
        );
      } else if (err instanceof ApiError && err.status === 403) {
        setError("Forbidden (403): unauthenticated BYOK runs cannot open Pull Requests.");
      } else if (err instanceof ApiError && err.status === 429) {
        setError("Rate limited (429): hourly public BYOK run cap reached.");
      } else {
        setError(err instanceof Error ? err.message : "Failed to start run");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Start Remediation Run"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-3 sm:p-4"
    >
      <div className="max-h-[90vh] w-full max-w-lg overflow-y-auto border border-neutral-700 bg-[#0a0a0a]">
        <div className="flex items-center justify-between border-b border-neutral-800 px-5 py-3.5">
          <h2 className="font-mono text-xs font-semibold tracking-widest text-neutral-100 uppercase">
            Start Remediation Run
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="text-neutral-400 hover:text-neutral-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="grid grid-cols-2 border-b border-neutral-800">
          <button
            type="button"
            onClick={() => {
              setTab("repo");
              setFlakyCheck(true);
              setError(null);
            }}
            className={`px-3 py-2 font-mono text-[11px] tracking-wider uppercase transition-colors ${
              tab === "repo"
                ? "bg-neutral-100 text-black"
                : "bg-black text-neutral-400 hover:text-neutral-200"
            }`}
          >
            Public GitHub (BYOK)
          </button>
          <button
            type="button"
            onClick={() => {
              setTab("fixture");
              setFlakyCheck(false);
              setError(null);
            }}
            className={`border-l border-neutral-800 px-3 py-2 font-mono text-[11px] tracking-wider uppercase transition-colors ${
              tab === "fixture"
                ? "bg-neutral-100 text-black"
                : "bg-black text-neutral-400 hover:text-neutral-200"
            }`}
          >
            Eval Fixtures
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 p-5">
          {!publicByokEnabled && !token.trim() ? (
            <div className="space-y-2 border border-amber-500/40 bg-amber-950/20 px-3 py-2.5 font-mono text-[10px] leading-relaxed text-amber-200">
              <p>
                Live cloud sandbox runs require an API token (
                <span className="text-amber-100">PATCHPILOT_API_TOKEN</span>) to protect sandbox
                compute and server tokens.
              </p>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={onOpenReplay}
                  className="border border-amber-400/50 bg-black px-2 py-0.5 text-[10px] text-amber-100 hover:border-amber-200"
                >
                  Open Replay Mode
                </button>
                <button
                  type="button"
                  onClick={onOpenInstallAction}
                  className="border border-amber-400/50 bg-black px-2 py-0.5 text-[10px] text-amber-100 hover:border-amber-200"
                >
                  Use GitHub Action (@v1)
                </button>
              </div>
            </div>
          ) : null}

          {tab === "repo" ? (
            <>
              <div>
                <label
                  htmlFor="repo-url"
                  className="mb-1.5 block font-mono text-[10px] tracking-widest text-neutral-400 uppercase"
                >
                  Public GitHub Repository
                </label>
                <input
                  id="repo-url"
                  type="text"
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  placeholder="https://github.com/owner/repo or owner/repo"
                  className="w-full border border-neutral-700 bg-black px-3 py-2 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="git-ref"
                    className="mb-1.5 block font-mono text-[10px] tracking-widest text-neutral-400 uppercase"
                  >
                    Branch / Ref (Optional)
                  </label>
                  <input
                    id="git-ref"
                    type="text"
                    value={gitRef}
                    onChange={(e) => setGitRef(e.target.value)}
                    placeholder="main"
                    className="w-full border border-neutral-700 bg-black px-3 py-2 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="test-command"
                    className="mb-1.5 block font-mono text-[10px] tracking-widest text-neutral-400 uppercase"
                  >
                    Test Command (Auto-detected)
                  </label>
                  <input
                    id="test-command"
                    type="text"
                    value={testCommand}
                    onChange={(e) => setTestCommand(e.target.value)}
                    placeholder="pytest -q | vitest | jest | node --test"
                    className="w-full border border-neutral-700 bg-black px-3 py-2 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                  />
                </div>
              </div>
              <p className="-mt-2 font-mono text-[10px] text-neutral-500">
                Supports Python (pytest) and TypeScript/JavaScript (vitest / jest / node --test)
                public repos.
              </p>

              <div className="space-y-3 border border-neutral-800 bg-black p-3">
                <div className="flex items-center gap-1.5 font-mono text-[10px] text-emerald-300">
                  <Lock className="h-3 w-3 shrink-0" />
                  <span>Sent via HTTPS header for this single run only — never stored.</span>
                </div>
                <div>
                  <label
                    htmlFor="gemini-byok"
                    className="mb-1 block font-mono text-[10px] tracking-widest text-neutral-400 uppercase"
                  >
                    Gemini API Key (X-Gemini-Api-Key)
                  </label>
                  <input
                    id="gemini-byok"
                    type="password"
                    autoComplete="off"
                    value={geminiApiKey}
                    onChange={(e) => setGeminiApiKey(e.target.value)}
                    placeholder="Optional if server token or local .env is configured"
                    className="w-full border border-neutral-700 bg-[#0a0a0a] px-3 py-1.5 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="groq-byok"
                    className="mb-1 block font-mono text-[10px] tracking-widest text-neutral-400 uppercase"
                  >
                    Groq API Key (Optional — Cross-Model Audit)
                  </label>
                  <input
                    id="groq-byok"
                    type="password"
                    autoComplete="off"
                    value={groqApiKey}
                    onChange={(e) => setGroqApiKey(e.target.value)}
                    placeholder="Optional X-Groq-Api-Key"
                    className="w-full border border-neutral-700 bg-[#0a0a0a] px-3 py-1.5 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="repo-api-token"
                    className="mb-1 block font-mono text-[10px] tracking-widest text-neutral-400 uppercase"
                  >
                    Control Plane Token (PATCHPILOT_API_TOKEN)
                  </label>
                  <input
                    id="repo-api-token"
                    type="password"
                    autoComplete="off"
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                    placeholder={
                      publicByokEnabled
                        ? "Optional when public BYOK is enabled"
                        : "Required for live cloud sandbox runs"
                    }
                    className="w-full border border-neutral-700 bg-[#0a0a0a] px-3 py-1.5 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                  />
                </div>
              </div>
            </>
          ) : (
            <>
              <div>
                <label
                  htmlFor="fixture-select"
                  className="mb-1.5 block font-mono text-[10px] tracking-widest text-neutral-400 uppercase"
                >
                  Bug Fixture
                </label>
                <select
                  id="fixture-select"
                  value={fixture}
                  onChange={(e) => setFixture(e.target.value)}
                  disabled={loadingFixtures || fixtures.length === 0}
                  className="w-full border border-neutral-700 bg-black px-3 py-2 font-mono text-xs text-neutral-100 focus:border-neutral-400 focus:outline-none"
                >
                  {fixtures.length === 0 ? (
                    <option value="">{loadingFixtures ? "Loading..." : "No fixtures found"}</option>
                  ) : (
                    fixtures.map((item) => (
                      <option key={item.fixture_id} value={item.fixture_id}>
                        {item.fixture_id}
                      </option>
                    ))
                  )}
                </select>
                {selectedMeta ? (
                  <div className="mt-2 border border-neutral-800 bg-black p-2.5 font-mono text-[11px] text-neutral-400">
                    {selectedMeta.description ? (
                      <p className="text-neutral-300">{selectedMeta.description}</p>
                    ) : null}
                    <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[10px]">
                      <span>
                        exception:{" "}
                        <span className="text-neutral-200">
                          {selectedMeta.expected_exception ?? "n/a"}
                        </span>
                      </span>
                      <span className="break-all">
                        test:{" "}
                        <span className="text-neutral-200">
                          {selectedMeta.failing_test ?? "n/a"}
                        </span>
                      </span>
                    </div>
                  </div>
                ) : null}
              </div>

              <div>
                <label
                  htmlFor="api-token"
                  className="mb-1.5 block font-mono text-[10px] tracking-widest text-neutral-400 uppercase"
                >
                  Bearer Token (Optional — stored in sessionStorage only)
                </label>
                <input
                  id="api-token"
                  type="password"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Leave blank if PATCHPILOT_API_TOKEN is unset"
                  className="w-full border border-neutral-700 bg-black px-3 py-2 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
                />
              </div>

              <label className="flex items-center gap-2 font-mono text-xs text-neutral-300">
                <input
                  type="checkbox"
                  checked={hybrid}
                  onChange={(e) => setHybrid(e.target.checked)}
                  className="h-3.5 w-3.5 accent-neutral-100"
                />
                Use pgvector Hybrid Code Retrieval (RRF)
              </label>
            </>
          )}

          <label className="flex items-center gap-2 font-mono text-xs text-neutral-300">
            <input
              type="checkbox"
              checked={flakyCheck}
              onChange={(e) => setFlakyCheck(e.target.checked)}
              className="h-3.5 w-3.5 accent-neutral-100"
            />
            Double-reproduce failure (Flaky-Test Guard)
          </label>

          <label className="flex items-center gap-2 font-mono text-xs text-neutral-300">
            <input
              type="checkbox"
              checked={force}
              onChange={(e) => setForce(e.target.checked)}
              className="h-3.5 w-3.5 accent-neutral-100"
            />
            Bypass dedup cache (force)
          </label>

          {error ? (
            <div className="border border-red-500/50 bg-red-950/30 px-3 py-2 font-mono text-xs text-red-300">
              {error}
            </div>
          ) : null}

          <div className="flex justify-end gap-2 border-t border-neutral-800 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="border border-neutral-700 bg-black px-3.5 py-1.5 font-mono text-xs tracking-wider text-neutral-300 uppercase hover:border-neutral-500"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting || (tab === "fixture" && !fixture)}
              className="inline-flex items-center gap-1.5 border border-neutral-100 bg-neutral-100 px-3.5 py-1.5 font-mono text-xs font-medium tracking-wider text-black uppercase hover:bg-white disabled:cursor-not-allowed disabled:opacity-50"
            >
              <Play className="h-3 w-3" />
              {submitting ? "Starting..." : "Launch Run"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
