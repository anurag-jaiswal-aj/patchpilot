from api.checkout import final_price_cents

def test_under_cap() -> None:
    assert final_price_cents(1000, 10, 10, max_pct=30) == 800

def test_stacked_discount_is_capped() -> None:
    assert final_price_cents(1000, 20, 25, max_pct=30) == 700
