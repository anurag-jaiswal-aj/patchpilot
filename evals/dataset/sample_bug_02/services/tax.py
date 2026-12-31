def compute_tax_cents(net_subtotal_cents: int, tax_rate_bps: int) -> int:
    if net_subtotal_cents < 0 or not 0 <= tax_rate_bps <= 10_000:
        raise ValueError("Invalid tax parameters")
    return (net_subtotal_cents * tax_rate_bps) // 10_000
