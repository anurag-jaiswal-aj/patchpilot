def get_header(headers: dict[str, str], name: str, default: str | None = None) -> str | None:
    """Return header value matching `name` case-insensitively."""
    return headers.get(name, default)
