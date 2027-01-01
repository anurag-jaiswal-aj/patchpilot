from src.config import resolve_timeout_seconds

def test_timeout_over_cap() -> None:
    assert resolve_timeout_seconds(120, hard_cap=60) == 60

def test_timeout_is_capped() -> None:
    assert resolve_timeout_seconds(15, hard_cap=60) == 15
