from src.metrics import compute_ratio

def test_ratio_calculation() -> None:
    assert compute_ratio(1, 2) == 0.5
