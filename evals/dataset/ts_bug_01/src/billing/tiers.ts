export interface TierQuote {
  tier: "starter" | "growth" | "enterprise";
  discountPct: number;
  netCents: number;
}

export function calculateTierQuote(seats: number, unitCents: number): TierQuote {
  if (seats <= 0 || unitCents < 0) {
    throw new Error("Invalid seat count or unit price");
  }
  let tier: TierQuote["tier"] = "starter";
  let discountPct = 0;

  if (seats > 50) {
    tier = "enterprise";
    discountPct = 20;
  } else if (seats > 10) {
    tier = "growth";
    discountPct = 10;
  }

  const gross = seats * unitCents;
  const discount = Math.floor((gross * discountPct) / 100);
  return {
    tier,
    discountPct,
    netCents: gross - discount,
  };
}
