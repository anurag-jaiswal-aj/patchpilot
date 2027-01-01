import { describe, expect, it } from "vitest";
import { calculateTierQuote } from "../src/billing/tiers";

describe("calculateTierQuote", () => {
  it("keeps starter pricing below 10 seats", () => {
    expect(calculateTierQuote(5, 1000)).toEqual({
      tier: "starter",
      discountPct: 0,
      netCents: 5000,
    });
  });

  it("applies growth tier at the exact 10-seat boundary", () => {
    expect(calculateTierQuote(10, 1000)).toEqual({
      tier: "growth",
      discountPct: 10,
      netCents: 9000,
    });
  });

  it("applies enterprise tier at the exact 50-seat boundary", () => {
    expect(calculateTierQuote(50, 1000)).toEqual({
      tier: "enterprise",
      discountPct: 20,
      netCents: 40000,
    });
  });
});
