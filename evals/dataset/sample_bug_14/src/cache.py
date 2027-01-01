class TTLCache:
    """In-memory cache where entries expire once `now >= expires_at`."""
    def __init__(self) -> None:
        self._entries: dict[str, tuple[str, int]] = {}

    def set(self, key: str, value: str, *, ttl: int, now: int) -> None:
        self._entries[key] = (value, now + ttl)

    def get(self, key: str, *, now: int) -> str | None:
        entry = self._entries.get(key)
        if entry is None:
            return None
        value, expires_at = entry
        if now > expires_at:
            del self._entries[key]
            return None
        return value
