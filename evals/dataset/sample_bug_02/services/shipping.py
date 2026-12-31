FREE_SHIPPING_THRESHOLD_CENTS = 5000
STANDARD_SHIPPING_CENTS = 699


def quote_shipping_cents(net_subtotal_cents: int) -> int:
    if net_subtotal_cents < 0:
        raise ValueError("Subtotal must be non-negative")
    return 0 if net_subtotal_cents >= FREE_SHIPPING_THRESHOLD_CENTS else STANDARD_SHIPPING_CENTS
