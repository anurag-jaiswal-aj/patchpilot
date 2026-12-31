from src.billing import calculate_order_total_cents


def test_basic_discount_with_shipping() -> None:
    total = calculate_order_total_cents(
        subtotal_cents=4000,
        discount_pct=10,
        coupon_cents=500,
        free_shipping_min_cents=5000,
        shipping_cents=799,
    )
    assert total == 3899


def test_large_order_gets_free_shipping() -> None:
    total = calculate_order_total_cents(
        subtotal_cents=8000,
        discount_pct=10,
        coupon_cents=0,
        free_shipping_min_cents=5000,
        shipping_cents=799,
    )
    assert total == 7200


def test_free_shipping_uses_discounted_subtotal_and_floors_coupon() -> None:
    assert (
        calculate_order_total_cents(
            subtotal_cents=6000,
            discount_pct=20,
            coupon_cents=0,
            free_shipping_min_cents=5000,
            shipping_cents=799,
        )
        == 5599
    )
    assert (
        calculate_order_total_cents(
            subtotal_cents=5000,
            discount_pct=0,
            coupon_cents=0,
            free_shipping_min_cents=5000,
            shipping_cents=799,
        )
        == 5000
    )
    assert (
        calculate_order_total_cents(
            subtotal_cents=1000,
            discount_pct=0,
            coupon_cents=1500,
            free_shipping_min_cents=5000,
            shipping_cents=799,
        )
        == 799
    )
