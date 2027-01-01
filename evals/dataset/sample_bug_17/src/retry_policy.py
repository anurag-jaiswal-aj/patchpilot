def should_retry(retries_done: int, max_retries: int, status_code: int) -> bool:
    """Return True if status_code is 429 or 5xx and retries_done < max_retries."""
    if status_code != 429 and not (500 <= status_code <= 599):
        return False
    return retries_done <= max_retries
