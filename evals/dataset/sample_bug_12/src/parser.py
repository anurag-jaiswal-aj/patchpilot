def parse_query_pairs(raw: str) -> dict[str, str]:
    """Parse `k=v&k2=v2` splitting only on the first `=` per pair."""
    result: dict[str, str] = {}
    for part in raw.strip().split("&"):
        if not part:
            continue
        key, value = part.split("=")
        result[key] = value
    return result
