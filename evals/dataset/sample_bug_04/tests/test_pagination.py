from src.pagination import paginate

def test_invalid_page_raises() -> None:
    import pytest
    with pytest.raises(ValueError):
        paginate(["a"], page=0, page_size=2)

def test_first_page_starts_at_zero() -> None:
    assert paginate(["a", "b", "c", "d"], page=1, page_size=2) == ["a", "b"]
    assert paginate(["a", "b", "c", "d"], page=2, page_size=2) == ["c", "d"]
