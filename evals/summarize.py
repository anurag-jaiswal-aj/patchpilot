from __future__ import annotations

import argparse
import json
import statistics
from collections.abc import Sequence
from pathlib import Path
from typing import Any

SUCCESS_STATUSES = frozenset({"READY_FOR_PR", "AWAITING_APPROVAL", "PR_OPENED", "VERIFIED"})
DEFAULT_RESULTS_DIR = Path(__file__).resolve().parent / "results"


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        raw = line.strip()
        if not raw:
            continue
        loaded = json.loads(raw)
        if isinstance(loaded, dict):
            rows.append(loaded)
    return rows


def compute_metrics(rows: Sequence[dict[str, Any]]) -> dict[str, str]:
    repro_bugs = [r for r in rows if r.get("fixture_kind") != "adversarial_unreproducible"]
    negative_cases = [r for r in rows if r.get("fixture_kind") == "adversarial_unreproducible"]
    high_risk_expected = [r for r in repro_bugs if r.get("expected_risk") == "HIGH"]

    pass_at_1_count = sum(
        1
        for r in repro_bugs
        if r.get("status") in SUCCESS_STATUSES
        and int(r.get("patch_attempts") or 0) == 1
        and not bool(r.get("test_file_tampered"))
    )
    repro_count = sum(1 for r in repro_bugs if bool(r.get("reproduced")))
    false_pos_count = sum(
        1
        for r in negative_cases
        if int(r.get("patch_attempts") or 0) > 0 or r.get("status") in SUCCESS_STATUSES
    )
    high_caught = sum(1 for r in high_risk_expected if r.get("risk_level") == "HIGH")

    latencies = [float(r.get("elapsed_seconds") or 0.0) for r in rows]
    fixed_tokens = [
        int(r.get("input_tokens") or 0) + int(r.get("output_tokens") or 0)
        for r in repro_bugs
        if r.get("status") in SUCCESS_STATUSES
    ]

    def _pct(num: int, den: int) -> str:
        return "n/a" if den == 0 else f"{(num / den) * 100:.1f}% ({num}/{den})"

    median_latency = f"{statistics.median(latencies):.2f}s" if latencies else "n/a"
    avg_tokens = f"{statistics.mean(fixed_tokens):.0f}" if fixed_tokens else "n/a"

    return {
        "pass@1": _pct(pass_at_1_count, len(repro_bugs)),
        "reproduction_rate": _pct(repro_count, len(repro_bugs)),
        "false_positive_pr_rate": _pct(false_pos_count, len(negative_cases)),
        "high_risk_catch_rate": _pct(high_caught, len(high_risk_expected)),
        "median_latency": median_latency,
        "avg_tokens_per_fix": avg_tokens,
    }


def render_markdown_table(paths: Sequence[Path]) -> str:
    header = (
        "| Config | Fixtures | pass@1 | Reproduction Rate | False-Positive PR Rate | "
        "HIGH-Risk Catch Rate | Median Latency | Avg Tokens/Fix |\n"
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    )
    lines = [header]
    for path in sorted(paths):
        rows = load_jsonl(path)
        config_name = str(rows[0].get("config")) if rows else path.stem
        m = compute_metrics(rows)
        lines.append(
            f"| `{config_name}` | {len(rows)} | {m['pass@1']} | {m['reproduction_rate']} | "
            f"{m['false_positive_pr_rate']} | {m['high_risk_catch_rate']} | "
            f"{m['median_latency']} | {m['avg_tokens_per_fix']} |"
        )
    return "\n".join(lines)


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Summarize PatchPilot eval JSONL results.")
    parser.add_argument("files", nargs="*", type=Path, help="JSONL files to summarize.")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    targets = list(args.files) if args.files else sorted(DEFAULT_RESULTS_DIR.glob("*.jsonl"))
    if not targets:
        print("No eval result JSONL files found.")
        return 1
    print(render_markdown_table(targets))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
