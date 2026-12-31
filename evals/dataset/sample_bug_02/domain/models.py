from dataclasses import dataclass


@dataclass(frozen=True)
class OrderLine:
    sku: str
    unit_price_cents: int
    quantity: int


@dataclass(frozen=True)
class CustomerProfile:
    customer_id: str
    annual_spend_cents: int
    loyalty_points: int


@dataclass(frozen=True)
class OrderReceipt:
    raw_subtotal_cents: int
    rebate_cents: int
    net_subtotal_cents: int
    tax_cents: int
    shipping_cents: int
    total_cents: int
