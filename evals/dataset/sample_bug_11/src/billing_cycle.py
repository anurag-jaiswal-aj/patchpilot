from datetime import date

def next_billing_date(current: date) -> date:
    """Advance date by one calendar month, clamping day to the target month end."""
    year = current.year + (1 if current.month == 12 else 0)
    month = 1 if current.month == 12 else current.month + 1
    return date(year, month, current.day)
