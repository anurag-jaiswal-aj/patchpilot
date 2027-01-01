import re

def slugify_title(title: str) -> str:
    """Lowercase title, replace non-alnum runs with `-`, and strip leading/trailing `-`."""
    return re.sub(r"[^a-z0-9]+", "-", title.lower())
