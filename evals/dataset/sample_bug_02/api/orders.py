from collections.abc import Sequence

from domain.models import CustomerProfile, OrderLine, OrderReceipt
from services.pricing import price_order
from services.shipping import quote_shipping_cents
from services.tax import compute_tax_cents


def create_order_receipt(
    lines: Sequence[OrderLine],
    profile: CustomerProfile,
    *,
    tax_rate_bps: int = 800,
) -> OrderReceipt:
    raw_subtotal, rebate, net_subtotal = price_order(lines, profile)
    tax = compute_tax_cents(net_subtotal, tax_rate_bps)
    shipping = quote_shipping_cents(net_subtotal)
    total = net_subtotal + tax + shipping
    return OrderReceipt(
        raw_subtotal_cents=raw_subtotal,
        rebate_cents=rebate,
        net_subtotal_cents=net_subtotal,
        tax_cents=tax,
        shipping_cents=shipping,
        total_cents=total,
    )
