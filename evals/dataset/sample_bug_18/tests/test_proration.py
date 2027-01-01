from src.proration import prorate_cents

def test_exact_division() -> None:
    assert prorate_cents(3000, 10, 30) == 1000

def test_rounds_half_up() -> None:
    assert prorate_cents(100, 1, 2) == 50
    assert prorate_cents(101, 1, 2) == 51
