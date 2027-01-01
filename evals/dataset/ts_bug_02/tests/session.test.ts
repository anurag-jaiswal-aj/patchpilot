import { describe, expect, it } from "vitest";
import { isSessionActive, isSessionExpired } from "../src/auth/session";

describe("session expiration", () => {
  const base = { userId: "u_123", issuedAtMs: 1_000, ttlMs: 60_000, revoked: false };

  it("keeps session active before TTL expires", () => {
    expect(isSessionActive(base, 60_999)).toBe(true);
  });

  it("treats session as expired at the exact TTL boundary", () => {
    expect(isSessionExpired(base, 61_000)).toBe(true);
    expect(isSessionActive(base, 61_000)).toBe(false);
  });

  it("rejects revoked sessions", () => {
    expect(isSessionActive({ ...base, revoked: true }, 5_000)).toBe(false);
  });
});
