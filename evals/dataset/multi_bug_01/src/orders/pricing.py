from __future__ import annotations

from src.orders.currency import apply_tax_cents


def compute_order_total_cents(
    items: list[tuple[int, int]],
    *,
    discount_pct: int = 0,
    rate_bps: int = 800,
) -> int:
    """Compute final order total in cents with discount applied before tax."""
    if not (0 <= discount_pct <= 100):
        raise ValueError("discount_pct must be between 0 and 100")
    subtotal = sum(qty * unit_cents for qty, unit_cents in items)
    discount = (subtotal * discount_pct) // 100
    taxed = apply_tax_cents(subtotal, rate_bps=rate_bps)
    return max(0, taxed - discount)
