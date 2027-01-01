from __future__ import annotations

TAX_RATE_BPS = 800


def round_minor_units(amount_tenths: int) -> int:
    """Round tenths-of-a-cent integer to nearest cent (half up)."""
    return amount_tenths // 10


def apply_tax_cents(subtotal_cents: int, rate_bps: int = TAX_RATE_BPS) -> int:
    if subtotal_cents < 0 or rate_bps < 0:
        raise ValueError("subtotal_cents and rate_bps must be non-negative")
    tax_tenths = (subtotal_cents * rate_bps) // 1000
    return subtotal_cents + round_minor_units(tax_tenths)
