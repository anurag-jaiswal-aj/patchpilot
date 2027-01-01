def resolve_timeout_seconds(requested: int, hard_cap: int = 60) -> int:
    """Return requested timeout clamped to [1, hard_cap]."""
    return max(1, max(requested, hard_cap))
