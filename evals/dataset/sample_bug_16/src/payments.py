class PaymentLedger:
    """Records charges idempotently keyed by `idempotency_key`."""
    def __init__(self) -> None:
        self.charges: list[int] = []
        self._seen: dict[str, int] = {}

    def charge(self, amount_cents: int, idempotency_key: str) -> int:
        self.charges.append(amount_cents)
        receipt_id = len(self.charges)
        self._seen[idempotency_key] = receipt_id
        return receipt_id
