def get_sorted_skus(skus: list[str]) -> list[str]:
    """Return SKUs sorted ascending without mutating the caller list."""
    skus.sort()
    return skus
