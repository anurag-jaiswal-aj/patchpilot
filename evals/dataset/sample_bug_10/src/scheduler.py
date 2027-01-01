from datetime import UTC, datetime

def to_utc_iso(dt: datetime) -> str:
    """Convert aware timestamps to UTC; treat naive timestamps as UTC."""
    if dt.tzinfo is None:
        return dt.isoformat()
    return dt.astimezone(UTC).replace(tzinfo=None).isoformat()
