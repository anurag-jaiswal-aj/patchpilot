from src.security.rbac import can_access_resource

def test_denied_without_role() -> None:
    assert can_access_resource({"viewer"}, "billing") is False

def test_admin_override_allows_access() -> None:
    assert can_access_resource({"admin"}, "billing") is True
    assert can_access_resource({"billing"}, "billing") is True
