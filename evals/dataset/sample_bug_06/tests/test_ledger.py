from migrations.ledger import apply_migration_delta

def test_credit_only() -> None:
    assert apply_migration_delta(1000, 250, 0) == 1250

def test_debit_reduces_balance() -> None:
    assert apply_migration_delta(1000, 250, 400) == 850
