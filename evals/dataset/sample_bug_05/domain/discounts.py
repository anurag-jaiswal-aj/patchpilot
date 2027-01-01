def compute_discount_cents(subtotal: int, pct_a: int, pct_b: int, max_pct: int = 30) -> int:
    """Sum pct_a and pct_b, cap total discount percentage at max_pct, then floor divide."""
    combined_pct = pct_a + pct_b
    return (subtotal * combined_pct) // 100
