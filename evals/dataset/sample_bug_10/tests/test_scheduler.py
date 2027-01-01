from datetime import datetime, timedelta, timezone
from src.scheduler import to_utc_iso

def test_offset_conversion() -> None:
    dt = datetime(2026, 1, 1, 12, 0, tzinfo=timezone(timedelta(hours=2)))
    assert to_utc_iso(dt) == "2026-01-01T10:00:00"

def test_is_due_normalizes_to_utc() -> None:
    naive = datetime(2026, 1, 1, 10, 0)
    assert to_utc_iso(naive) == "2026-01-01T10:00:00+00:00"
