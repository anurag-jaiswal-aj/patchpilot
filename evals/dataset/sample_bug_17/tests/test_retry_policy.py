from src.retry_policy import should_retry

def test_non_retryable_status() -> None:
    assert should_retry(0, 3, 400) is False

def test_stops_at_max_retries() -> None:
    assert should_retry(2, 3, 503) is True
    assert should_retry(3, 3, 503) is False
