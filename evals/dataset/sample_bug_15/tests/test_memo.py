from src.memo import make_cache_key

def test_same_inputs_stable() -> None:
    assert make_cache_key("user", "12") == make_cache_key("user", "12")

def test_distinct_segments_produce_distinct_keys() -> None:
    assert make_cache_key("ab", "c") != make_cache_key("a", "bc")
