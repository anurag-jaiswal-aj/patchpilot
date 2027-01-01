from src.parser import parse_query_pairs

def test_simple_pairs() -> None:
    assert parse_query_pairs("a=1&b=2") == {"a": "1", "b": "2"}

def test_preserves_equals_in_value() -> None:
    assert parse_query_pairs("sig=abc==&k=1") == {"sig": "abc==", "k": "1"}
