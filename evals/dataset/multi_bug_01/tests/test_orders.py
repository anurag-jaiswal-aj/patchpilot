from __future__ import annotations

from src.orders.pricing import compute_order_total_cents


def test_order_total_basic_no_discount() -> None:
    assert compute_order_total_cents([(2, 500)], discount_pct=0, rate_bps=800) == 1080


def test_order_total_applies_tax_after_discount_and_rounds_half_up() -> None:
    assert compute_order_total_cents([(1, 150)], discount_pct=20, rate_bps=625) == 128
