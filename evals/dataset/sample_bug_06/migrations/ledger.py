def apply_migration_delta(balance_cents: int, credit_cents: int, debit_cents: int) -> int:
    """Apply credit (+) and debit (-) to an existing ledger balance."""
    return balance_cents + credit_cents + debit_cents
