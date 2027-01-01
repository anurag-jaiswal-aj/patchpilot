def paginate(items: list[str], page: int, page_size: int) -> list[str]:
    """Return the 1-indexed page slice of items."""
    if page < 1 or page_size < 1:
        raise ValueError("page and page_size must be >= 1")
    start = page * page_size
    return items[start : start + page_size]
