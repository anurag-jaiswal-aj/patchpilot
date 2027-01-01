export interface SessionRecord {
  userId: string;
  issuedAtMs: number;
  ttlMs: number;
  revoked: boolean;
}

export function isSessionExpired(session: SessionRecord, nowMs: number): boolean {
  if (session.ttlMs < 0) {
    throw new Error("ttlMs must be non-negative");
  }
  return nowMs > session.issuedAtMs + session.ttlMs;
}

export function isSessionActive(session: SessionRecord, nowMs: number): boolean {
  return !session.revoked && !isSessionExpired(session, nowMs);
}
