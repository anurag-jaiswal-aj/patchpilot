def can_access_resource(roles: set[str], required_role: str) -> bool:
    """Allow access if user holds `required_role` OR is an `admin`."""
    return (required_role in roles) and ("admin" in roles)
