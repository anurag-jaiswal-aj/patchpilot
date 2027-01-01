"use client";

import { Play, X } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, createRun, fetchFixtures } from "@/lib/api";
import { getStoredApiToken, setStoredApiToken } from "@/lib/config";
import type { FixtureInfo, RunRecord } from "@/lib/types";

interface NewRunModalProps {
  open: boolean;
  onClose: () => void;
  onCreated: (run: RunRecord) => void;
}

export function NewRunModal({ open, onClose, onCreated }: NewRunModalProps) {
  const [fixtures, setFixtures] = useState<FixtureInfo[]>([]);
  const [fixture, setFixture] = useState("");
  const [repoUrl, setRepoUrl] = useState("");
  const [hybrid, setHybrid] = useState(false);
  const [token, setToken] = useState("");
  const [loadingFixtures, setLoadingFixtures] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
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
          setFixture((prev) => (prev && list.some((f) => f.fixture_id === prev) ? prev : first.fixture_id));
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
    if (!fixture || submitting) {
      return;
    }
    setSubmitting(true);
    setError(null);
    setStoredApiToken(token);
    try {
      const created = await createRun({
        fixture,
        repo_url: repoUrl.trim() || null,
        hybrid,
        token,
      });
      onCreated(created);
      onClose();
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 401) {
        setError("Unauthorized (401): provide a valid PATCHPILOT_API_TOKEN.");
      } else {
        setError(err instanceof Error ? err.message : "Failed to start run");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4">
      <div className="w-full max-w-lg border border-neutral-700 bg-[#0a0a0a]">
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

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 p-5">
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
                    <span className="text-neutral-200">{selectedMeta.failing_test ?? "n/a"}</span>
                  </span>
                </div>
              </div>
            ) : null}
          </div>

          <div>
            <label
              htmlFor="repo-url"
              className="mb-1.5 block font-mono text-[10px] tracking-widest text-neutral-400 uppercase"
            >
              GitHub Repo URL (Optional — enables live Draft PR)
            </label>
            <input
              id="repo-url"
              type="text"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              placeholder="https://github.com/owner/repo"
              className="w-full border border-neutral-700 bg-black px-3 py-2 font-mono text-xs text-neutral-100 placeholder:text-neutral-600 focus:border-neutral-400 focus:outline-none"
            />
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
              disabled={submitting || !fixture}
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
