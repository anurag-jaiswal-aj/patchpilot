from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence

from agent.languages import LanguageId, get_language_adapter
from agent.schemas import TriageResult


def normalize_repo_key(raw: str) -> str:
    cleaned = raw.strip().lower().rstrip("/")
    if cleaned.startswith("https://github.com/"):
        cleaned = cleaned[len("https://github.com/") :]
    elif cleaned.startswith("http://github.com/"):
        cleaned = cleaned[len("http://github.com/") :]
    elif cleaned.startswith("git@github.com:"):
        cleaned = cleaned[len("git@github.com:") :]
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    return cleaned.strip("/")


def normalize_test_command(command: Sequence[str]) -> str:
    tokens = [tok.strip() for tok in command if tok.strip()]
    if (
        len(tokens) >= 3
        and tokens[0] in {"python", "python3"}
        and tokens[1] == "-m"
        and tokens[2] == "pytest"
    ):
        tokens = ["pytest", *tokens[3:]]
    return " ".join(tokens)


def extract_failure_signature(
    triage: TriageResult | None,
    stdout: str,
    stderr: str,
    *,
    language: LanguageId = "python",
) -> list[str]:
    return get_language_adapter(language).extract_failure_signature(triage, stdout, stderr)


def compute_failure_fingerprint(
    repo_key: str,
    test_command: Sequence[str],
    failure_items: Sequence[str],
) -> str:
    payload = {
        "repo": normalize_repo_key(repo_key),
        "cmd": normalize_test_command(test_command),
        "failures": sorted({item.strip() for item in failure_items if item.strip()}),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
