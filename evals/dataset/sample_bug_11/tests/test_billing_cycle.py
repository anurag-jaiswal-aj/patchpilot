from datetime import date
from src.billing_cycle import next_billing_date

def test_mid_month_rollover() -> None:
    assert next_billing_date(date(2026, 12, 15)) == date(2027, 1, 15)

def test_jan_31_clamps_to_feb_end() -> None:
    assert next_billing_date(date(2026, 1, 31)) == date(2026, 2, 28)
    assert next_billing_date(date(2024, 1, 31)) == date(2024, 2, 29)
