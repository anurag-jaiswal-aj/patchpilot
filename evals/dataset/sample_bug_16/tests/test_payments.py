from src.payments import PaymentLedger

def test_distinct_keys_charge_twice() -> None:
    ledger = PaymentLedger()
    assert ledger.charge(500, "k1") != ledger.charge(500, "k2")
    assert ledger.charges == [500, 500]

def test_duplicate_idempotency_key_charges_once() -> None:
    ledger = PaymentLedger()
    first = ledger.charge(500, "dup")
    second = ledger.charge(500, "dup")
    assert first == second
    assert ledger.charges == [500]
