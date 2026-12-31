from collections.abc import Sequence

from domain.models import CustomerProfile, OrderLine
from domain.rules import compute_member_rebate_cents


def compute_raw_subtotal_cents(lines: Sequence[OrderLine]) -> int:
    total = 0
    for line in lines:
        if line.unit_price_cents < 0 or line.quantity < 0:
            raise ValueError("Line price and quantity must be non-negative")
        total += line.unit_price_cents * line.quantity
    return total


def price_order(lines: Sequence[OrderLine], profile: CustomerProfile) -> tuple[int, int, int]:
    raw_subtotal = compute_raw_subtotal_cents(lines)
    rebate = compute_member_rebate_cents(raw_subtotal, profile)
    net_subtotal = max(0, raw_subtotal - rebate)
    return raw_subtotal, rebate, net_subtotal
