from domain.discounts import compute_discount_cents

def final_price_cents(subtotal: int, pct_a: int, pct_b: int, max_pct: int = 30) -> int:
    return subtotal - compute_discount_cents(subtotal, pct_a, pct_b, max_pct)
