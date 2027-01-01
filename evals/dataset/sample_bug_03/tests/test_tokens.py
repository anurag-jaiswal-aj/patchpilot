from src.auth.tokens import is_token_active, is_token_expired


def test_fresh_token_is_active() -> None:
    assert is_token_expired(issued_at=1000, ttl_seconds=60, now=1030) is False
    assert is_token_active(issued_at=1000, ttl_seconds=60, now=1030) is True


def test_past_expiry_token_is_expired() -> None:
    assert is_token_expired(issued_at=1000, ttl_seconds=60, now=1061) is True
    assert is_token_active(issued_at=1000, ttl_seconds=60, now=1061) is False


def test_token_expires_at_exact_ttl_boundary() -> None:
    assert is_token_expired(issued_at=1000, ttl_seconds=60, now=1060) is True
    assert is_token_active(issued_at=1000, ttl_seconds=60, now=1060) is False
