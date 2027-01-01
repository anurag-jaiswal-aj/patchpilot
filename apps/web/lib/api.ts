import { getApiBaseUrl, getStoredApiToken } from "./config";
import {
  SSE_TERMINAL_EVENTS,
  type ApproveResponse,
  type FixtureInfo,
  type HealthResponse,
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
  "pr.opened",
  "pr.dry_run",
  "run.completed",
  "run.failed",
  "hitl.approved",
  "hitl.rejected",
  "webhook.received",
];

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function buildHeaders(includeJson: boolean, explicitToken?: string): HeadersInit {
  const headers: Record<string, string> = {};
  if (includeJson) {
    headers["Content-Type"] = "application/json";
  }
  const token = (explicitToken ?? getStoredApiToken()).trim();
  if (token.length > 0) {
    headers.Authorization = `Bearer ${token}`;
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
  const { timeoutMs = 8000, ...init } = options;
  const controller = new AbortController();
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
  }
}

export function fetchHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/health", { timeoutMs: 4000 });
}

export function fetchFixtures(): Promise<FixtureInfo[]> {
  return requestJson<FixtureInfo[]>("/api/fixtures", { timeoutMs: 5000 });
}

export function fetchRuns(limit = 50): Promise<RunSummary[]> {
  return requestJson<RunSummary[]>(`/api/runs?limit=${limit}`, { timeoutMs: 5000 });
}

export function fetchRunDetail(runId: string): Promise<RunDetailResponse> {
  return requestJson<RunDetailResponse>(`/api/runs/${encodeURIComponent(runId)}`, {
    timeoutMs: 6000,
  });
}

export function createRun(payload: {
  fixture: string;
  repo_url?: string | null;
  hybrid?: boolean;
  token?: string;
}): Promise<RunRecord> {
  return requestJson<RunRecord>("/api/runs", {
    method: "POST",
    headers: buildHeaders(true, payload.token),
    body: JSON.stringify({
      fixture: payload.fixture,
      repo_url: payload.repo_url?.trim() || null,
      hybrid: Boolean(payload.hybrid),
    }),
    timeoutMs: 10000,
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
