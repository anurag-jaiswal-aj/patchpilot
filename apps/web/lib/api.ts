import { getApiBaseUrl, getStoredApiToken } from "./config";
import {
  SSE_TERMINAL_EVENTS,
  type ApproveResponse,
  type FixtureInfo,
  type HealthResponse,
  type OutcomeMetrics,
  type PROutcomeRecord,
  type RunDetailResponse,
  type RunEventRecord,
  type RunRecord,
  type RunSummary,
} from "./types";

const KNOWN_SSE_EVENTS: readonly string[] = [
  "run.started",
  "node.started",
  "node.completed",
  "risk_gate.evaluated",
  "run.deduplicated",
  "pr.circuit_breaker",
  "pr.opened",
  "pr.dry_run",
  "run.completed",
  "run.failed",
  "hitl.approved",
  "hitl.rejected",
];

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function buildHeaders(
  includeJson: boolean,
  explicitToken?: string,
  byok?: { geminiApiKey?: string; groqApiKey?: string }
): HeadersInit {
  const headers: Record<string, string> = {};
  if (includeJson) {
    headers["Content-Type"] = "application/json";
  }
  const token = (explicitToken ?? getStoredApiToken()).trim();
  if (token.length > 0) {
    headers.Authorization = `Bearer ${token}`;
  }
  const geminiKey = byok?.geminiApiKey?.trim() ?? "";
  if (geminiKey.length > 0) {
    headers["X-Gemini-Api-Key"] = geminiKey;
  }
  const groqKey = byok?.groqApiKey?.trim() ?? "";
  if (groqKey.length > 0) {
    headers["X-Groq-Api-Key"] = groqKey;
  }
  return headers;
}

async function parseErrorDetail(resp: Response): Promise<string> {
  try {
    const data: unknown = await resp.json();
    if (
      typeof data === "object" &&
      data !== null &&
      "detail" in data &&
      typeof data.detail === "string"
    ) {
      return data.detail;
    }
  } catch {
    // Fallback to HTTP status text.
  }
  return `HTTP ${resp.status} ${resp.statusText}`.trim();
}

async function requestJson<T>(
  path: string,
  options: RequestInit & { timeoutMs?: number } = {}
): Promise<T> {
  const { timeoutMs = 8000, signal: callerSignal, ...init } = options;
  const controller = new AbortController();
  const onCallerAbort = () => controller.abort();
  if (callerSignal) {
    if (callerSignal.aborted) {
      controller.abort();
    } else {
      callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(`${getApiBaseUrl()}${path}`, {
      ...init,
      signal: controller.signal,
      cache: "no-store",
    });
    if (!resp.ok) {
      const detail = await parseErrorDetail(resp);
      throw new ApiError(detail, resp.status);
    }
    return (await resp.json()) as T;
  } finally {
    clearTimeout(timer);
    callerSignal?.removeEventListener("abort", onCallerAbort);
  }
}

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException && err.name === "AbortError";
}

export function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/health", { timeoutMs: 8000, signal });
}

export interface PublicKeyInfo {
  configured: boolean;
  algorithm: string;
  key_id: string | null;
  public_key: string | null;
}

export function fetchPublicKey(signal?: AbortSignal): Promise<PublicKeyInfo> {
  return requestJson<PublicKeyInfo>("/api/public-key", { timeoutMs: 6000, signal });
}

export function fetchFixtures(signal?: AbortSignal): Promise<FixtureInfo[]> {
  return requestJson<FixtureInfo[]>("/api/fixtures", { timeoutMs: 5000, signal });
}

export function fetchRuns(limit = 50, signal?: AbortSignal): Promise<RunSummary[]> {
  return requestJson<RunSummary[]>(`/api/runs?limit=${limit}`, { timeoutMs: 6000, signal });
}

export function fetchRunDetail(
  runId: string,
  signal?: AbortSignal
): Promise<RunDetailResponse> {
  return requestJson<RunDetailResponse>(`/api/runs/${encodeURIComponent(runId)}`, {
    timeoutMs: 6000,
    signal,
  });
}

export async function fetchRunDetailText(
  runId: string,
  signal?: AbortSignal
): Promise<string> {
  const controller = new AbortController();
  const onCallerAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) {
      controller.abort();
    } else {
      signal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const resp = await fetch(`${getApiBaseUrl()}/api/runs/${encodeURIComponent(runId)}`, {
      signal: controller.signal,
      cache: "no-store",
    });
    if (!resp.ok) {
      const detail = await parseErrorDetail(resp);
      throw new ApiError(detail, resp.status);
    }
    return await resp.text();
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onCallerAbort);
  }
}

export interface CreateRunPayload {
  fixture?: string | null;
  repo_url?: string | null;
  ref?: string | null;
  test_command?: string;
  hybrid?: boolean;
  flaky_check?: boolean;
  force?: boolean;
  token?: string;
  geminiApiKey?: string;
  groqApiKey?: string;
}

export function createRun(payload: CreateRunPayload): Promise<RunRecord> {
  const body: Record<string, unknown> = {
    hybrid: Boolean(payload.hybrid),
  };
  if (payload.test_command?.trim()) {
    body.test_command = payload.test_command.trim();
  }
  if (payload.fixture?.trim()) {
    body.fixture = payload.fixture.trim();
  }
  if (payload.repo_url?.trim()) {
    body.repo_url = payload.repo_url.trim();
  }
  if (payload.ref?.trim()) {
    body.ref = payload.ref.trim();
  }
  if (typeof payload.flaky_check === "boolean") {
    body.flaky_check = payload.flaky_check;
  }
  if (payload.force === true) {
    body.force = true;
  }
  return requestJson<RunRecord>("/api/runs", {
    method: "POST",
    headers: buildHeaders(true, payload.token, {
      geminiApiKey: payload.geminiApiKey,
      groqApiKey: payload.groqApiKey,
    }),
    body: JSON.stringify(body),
    timeoutMs: 12000,
  });
}

export function approveRun(
  runId: string,
  note: string,
  token?: string
): Promise<ApproveResponse> {
  return requestJson<ApproveResponse>(`/api/runs/${encodeURIComponent(runId)}/approve`, {
    method: "POST",
    headers: buildHeaders(true, token),
    body: JSON.stringify({ note }),
    timeoutMs: 25000,
  });
}

export function rejectRun(runId: string, note: string, token?: string): Promise<RunRecord> {
  return requestJson<RunRecord>(`/api/runs/${encodeURIComponent(runId)}/reject`, {
    method: "POST",
    headers: buildHeaders(true, token),
    body: JSON.stringify({ note }),
    timeoutMs: 10000,
  });
}

export function fetchOutcomeMetrics(signal?: AbortSignal): Promise<OutcomeMetrics> {
  return requestJson<OutcomeMetrics>("/api/metrics/outcomes", { timeoutMs: 6000, signal });
}

export function syncAllPrs(): Promise<OutcomeMetrics> {
  return requestJson<OutcomeMetrics>("/api/metrics/sync-prs", {
    method: "POST",
    timeoutMs: 20000,
  });
}

export function syncRunPr(runId: string): Promise<PROutcomeRecord> {
  return requestJson<PROutcomeRecord>(`/api/runs/${encodeURIComponent(runId)}/sync-pr`, {
    method: "POST",
    timeoutMs: 12000,
  });
}

function parseSseEventData(raw: string): RunEventRecord | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null) {
      return null;
    }
    const obj = parsed as Record<string, unknown>;
    if (
      typeof obj.run_id !== "string" ||
      typeof obj.seq !== "number" ||
      typeof obj.event_type !== "string" ||
      typeof obj.created_at !== "string"
    ) {
      return null;
    }
    const payload =
      typeof obj.payload === "object" && obj.payload !== null
        ? (obj.payload as Record<string, unknown>)
        : {};
    return {
      run_id: obj.run_id,
      seq: obj.seq,
      event_type: obj.event_type,
      payload_json: payload,
      created_at: obj.created_at,
    };
  } catch {
    return null;
  }
}

export interface StreamHandlers {
  afterSeq?: number;
  onEvent: (event: RunEventRecord) => void;
  onClose?: (reason: "terminal" | "error") => void;
}

export function subscribeRunEvents(runId: string, handlers: StreamHandlers): () => void {
  const afterSeq = handlers.afterSeq ?? 0;
  const url = `${getApiBaseUrl()}/api/runs/${encodeURIComponent(runId)}/stream?after_seq=${afterSeq}`;
  const source = new EventSource(url);
  let closed = false;

  const stop = (reason?: "terminal" | "error") => {
    if (closed) {
      return;
    }
    closed = true;
    source.close();
    if (reason) {
      handlers.onClose?.(reason);
    }
  };

  const handleMessage = (rawEvent: Event) => {
    if (closed) {
      return;
    }
    const msg = rawEvent as MessageEvent<string>;
    const record = parseSseEventData(msg.data);
    if (!record) {
      return;
    }
    handlers.onEvent(record);
    if (SSE_TERMINAL_EVENTS.has(record.event_type)) {
      stop("terminal");
    }
  };

  for (const eventName of KNOWN_SSE_EVENTS) {
    source.addEventListener(eventName, handleMessage);
  }
  source.onmessage = handleMessage;
  source.onerror = () => {
    stop("error");
  };

  return () => stop();
}
