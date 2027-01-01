"""Bearer token expiry validation."""


def is_token_expired(issued_at: int, ttl_seconds: int, now: int) -> bool:
    """Return True once a token has reached or passed its expiry timestamp.

    Expiry rules:
    1. Raise ValueError if `ttl_seconds` is negative.
    2. A token expires when `now >= issued_at + ttl_seconds`.
    """
    if ttl_seconds < 0:
        raise ValueError("ttl_seconds must be non-negative")
    return now > issued_at + ttl_seconds


def is_token_active(issued_at: int, ttl_seconds: int, now: int) -> bool:
    """Return True when a token is not before issuance and not yet expired."""
    if now < issued_at:
        return False
    return not is_token_expired(issued_at, ttl_seconds, now)
