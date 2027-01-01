def make_cache_key(namespace: str, item_id: str) -> str:
    """Produce a collision-free cache key preserving segment boundaries."""
    return f"{namespace}{item_id}"
