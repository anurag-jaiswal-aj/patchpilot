from domain.models import CustomerProfile

GOLD_TIER_THRESHOLD_CENTS = 100_000
GOLD_REBATE_PERCENT = 10


def is_gold_member(profile: CustomerProfile) -> bool:
    """Return True when annual spend reaches at least 100,000 cents ($1,000)."""
    return profile.annual_spend_cents > GOLD_TIER_THRESHOLD_CENTS


def compute_member_rebate_cents(subtotal_cents: int, profile: CustomerProfile) -> int:
    """Grant Gold members a 10% rebate (floor division); 0 otherwise."""
    if not is_gold_member(profile):
        return 0
    return (subtotal_cents * GOLD_REBATE_PERCENT) // 100
