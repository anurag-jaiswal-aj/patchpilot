from src.headers import get_header

def test_missing_header() -> None:
    assert get_header({"X-Trace": "1"}, "X-Other") is None

def test_lookup_is_case_insensitive() -> None:
    assert get_header({"Content-Type": "application/json"}, "content-type") == "application/json"
