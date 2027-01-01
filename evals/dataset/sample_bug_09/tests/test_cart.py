from src.cart import get_sorted_skus

def test_empty_cart() -> None:
    assert get_sorted_skus([]) == []

def test_sorted_cart_does_not_mutate_input() -> None:
    original = ["z", "a", "m"]
    assert get_sorted_skus(original) == ["a", "m", "z"]
    assert original == ["z", "a", "m"]
