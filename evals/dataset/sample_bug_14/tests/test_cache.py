from src.cache import TTLCache

def test_entry_returned_before_expiry() -> None:
    cache = TTLCache()
    cache.set("k", "v", ttl=10, now=100)
    assert cache.get("k", now=109) == "v"

def test_entry_expires_at_exact_ttl() -> None:
    cache = TTLCache()
    cache.set("k", "v", ttl=10, now=100)
    assert cache.get("k", now=110) is None
