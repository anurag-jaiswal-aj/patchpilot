from api.orders import create_order_receipt
from domain.models import CustomerProfile, OrderLine


def test_standard_customer_receipt() -> None:
    profile = CustomerProfile(customer_id="c-std", annual_spend_cents=20_000, loyalty_points=10)
    receipt = create_order_receipt([OrderLine(sku="mug", unit_price_cents=4000, quantity=1)], profile)
    assert receipt.total_cents == 5019


def test_gold_customer_above_threshold() -> None:
    profile = CustomerProfile(customer_id="c-gold", annual_spend_cents=150_000, loyalty_points=500)
    receipt = create_order_receipt([OrderLine(sku="lamp", unit_price_cents=6000, quantity=1)], profile)
    assert receipt.total_cents == 5832


def test_gold_customer_at_exact_threshold() -> None:
    profile = CustomerProfile(customer_id="c-edge", annual_spend_cents=100_000, loyalty_points=250)
    receipt = create_order_receipt([OrderLine(sku="lamp", unit_price_cents=6000, quantity=1)], profile)
    assert receipt.total_cents == 5832
