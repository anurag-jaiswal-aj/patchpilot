from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence

from agent.schemas import TriageResult

_FAILED_LINE_RE = re.compile(r"^\s*(?:FAILED|ERROR)\s+(\S+)", re.MULTILINE)
_TRACEBACK_FRAME_RE = re.compile(r'File "([^"]+)", line \d+, in ([^\s:]+)')
_EXCEPTION_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception)):?\s*(.*)$")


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
) -> list[str]:
    items: set[str] = set()
    if triage is not None and triage.failing_test_id.strip():
        items.add(f"test:{triage.failing_test_id.strip()}")

    combined = f"{stdout}\n{stderr}"
    for match in _FAILED_LINE_RE.finditer(combined):
        node_id = match.group(1).strip()
        if node_id:
            items.add(f"test:{node_id}")

    if items:
        return sorted(items)

    frames = _TRACEBACK_FRAME_RE.findall(combined)
    if frames:
        file_path, func_name = frames[-1]
        items.add(f"frame:{file_path.strip()}:{func_name.strip()}")

    if triage is not None and triage.exception_type.strip():
        items.add(f"exc:{triage.exception_type.strip()}")
    else:
        for line in reversed(combined.splitlines()):
            exc_match = _EXCEPTION_LINE_RE.match(line.strip())
            if exc_match:
                items.add(f"exc:{exc_match.group(1)}")
                break

    if not items:
        items.add("unknown_failure")
    return sorted(items)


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
