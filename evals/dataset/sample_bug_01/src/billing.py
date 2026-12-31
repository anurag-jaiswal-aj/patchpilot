"""Order billing total calculation."""


def calculate_order_total_cents(
    subtotal_cents: int,
    discount_pct: int = 0,
    coupon_cents: int = 0,
    free_shipping_min_cents: int = 5000,
    shipping_cents: int = 799,
) -> int:
    """Calculate the final order total in integer cents.

    Pricing rules:
    1. Apply `discount_pct` to `subtotal_cents` using integer floor division
       for the discount amount.
    2. Subtract `coupon_cents` from that result and floor the discounted
       subtotal at 0 before shipping is considered.
    3. Waive shipping when the discounted subtotal is at least
       `free_shipping_min_cents`.
    4. Return the discounted subtotal plus shipping.
    """
    if (
        subtotal_cents < 0
        or coupon_cents < 0
        or free_shipping_min_cents < 0
        or shipping_cents < 0
    ):
        raise ValueError("Monetary values must be non-negative")
    if not 0 <= discount_pct <= 100:
        raise ValueError("discount_pct must be between 0 and 100")

    after_pct = subtotal_cents - (subtotal_cents * discount_pct) // 100
    discounted_subtotal = after_pct - coupon_cents
    shipping = 0 if subtotal_cents > free_shipping_min_cents else shipping_cents
    return max(0, discounted_subtotal + shipping)
