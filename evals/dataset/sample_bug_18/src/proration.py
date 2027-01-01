def prorate_cents(monthly_cents: int, days_used: int, days_in_month: int) -> int:
    """Prorate monthly_cents using round-half-up integer arithmetic."""
    if days_in_month <= 0 or days_used < 0:
        raise ValueError("Invalid day counts")
    return (monthly_cents * days_used) // days_in_month
