from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
API_DIR = REPO_ROOT / "apps" / "api"
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

from agent.graph import BudgetConfig, run_remediation  # noqa: E402
from agent.router import LLMRouter  # noqa: E402
from agent.schemas import FailureReport, RunStatus  # noqa: E402
from config import Settings  # noqa: E402
from integrations.github_repo import fetch_public_github_repo  # noqa: E402
from integrations.proof_bundle import estimate_cost_usd  # noqa: E402
from retrieval.hybrid import HybridCodeRetriever  # noqa: E402
from sandbox.base import ExecutionResult, SandboxConfig, SandboxProvider  # noqa: E402
from sandbox.docker_impl import DockerSandboxProvider  # noqa: E402

DEFAULT_MANIFEST = REPO_ROOT / "evals" / "oss_manifest.json"
DEFAULT_OUTPUT = REPO_ROOT / "evals" / "results" / "oss_benchmark_v1.json"
_CACHE_DIR = REPO_ROOT / "evals" / ".oss_cache"


class SrcLayoutDockerSandbox(SandboxProvider):
    """DockerSandboxProvider wrapper adding /workspace/src to PYTHONPATH when src/ exists."""

    def __init__(self, inner: DockerSandboxProvider) -> None:
        self._inner = inner

    def is_available(self) -> bool:
        return self._inner.is_available()

    def run(
        self,
        files: Mapping[str, str],
        command: Sequence[str],
        *,
        timeout_seconds: int | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        has_src = any(p.startswith("src/") for p in files)
        merged_env = dict(env or {})
        if has_src and "PYTHONPATH" not in merged_env:
            merged_env["PYTHONPATH"] = "/workspace:/workspace/src"
        return self._inner.run(
            files,
            command,
            timeout_seconds=timeout_seconds,
            env=merged_env or None,
        )


def _fetch_file_at_ref(repo: str, path: str, ref: str) -> str:
    """Fetch a single UTF-8 file from GitHub at a pinned commit SHA using gh api."""
    raw = subprocess.check_output(
        [
            "gh",
            "api",
            "-H",
            "Accept: application/vnd.github.raw",
            f"repos/{repo}/contents/{path}?ref={ref}",
        ],
        text=True,
    )
    return raw


def _load_base_workspace(repo: str, base_commit: str, *, use_cache: bool = True) -> dict[str, str]:
    cache_file = _CACHE_DIR / f"{repo.replace('/', '__')}__{base_commit[:12]}.json"
    if use_cache and cache_file.is_file():
        loaded = json.loads(cache_file.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            return {str(k): str(v) for k, v in loaded.items()}

    ws = asyncio.run(
        fetch_public_github_repo(
            f"https://github.com/{repo}",
            ref=base_commit,
            timeout_seconds=30.0,
            max_files=800,
        )
    )
    if use_cache:
        _CACHE_DIR.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(json.dumps(ws.files), encoding="utf-8")
    return dict(ws.files)


def _build_entry_workspaces(
    entry: Mapping[str, Any],
    *,
    use_cache: bool = True,
) -> tuple[dict[str, str], dict[str, str]]:
    """Return (buggy_ws_with_fix_tests, fixed_ws_with_fix_tests_and_src)."""
    repo = str(entry["repo"])
    base_commit = str(entry["base_commit"])
    fix_commit = str(entry["fix_commit"])
    test_files: list[str] = [str(p) for p in entry["test_files"]]
    src_files: list[str] = [str(p) for p in entry["source_files"]]

    base_ws = _load_base_workspace(repo, base_commit, use_cache=use_cache)
    buggy_ws = dict(base_ws)
    for tpath in test_files:
        buggy_ws[tpath] = _fetch_file_at_ref(repo, tpath, fix_commit)

    fixed_ws = dict(buggy_ws)
    for spath in src_files:
        fixed_ws[spath] = _fetch_file_at_ref(repo, spath, fix_commit)

    return buggy_ws, fixed_ws


def validate_manifest(
    manifest_path: Path,
    *,
    sandbox: SandboxProvider,
    use_cache: bool = True,
) -> tuple[list[dict[str, Any]], bool]:
    entries: list[dict[str, Any]] = json.loads(manifest_path.read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = []
    all_ok = True

    for entry in entries:
        entry_id = str(entry["id"])
        cmd = [str(tok) for tok in entry["test_command"]]
        print(f"[validate] {entry_id} ({entry['repo']}@{entry['fix_commit'][:8]}) ...", flush=True)
        try:
            buggy_ws, fixed_ws = _build_entry_workspaces(entry, use_cache=use_cache)
            buggy_res = sandbox.run(buggy_ws, cmd, timeout_seconds=60)
            fixed_res = sandbox.run(fixed_ws, cmd, timeout_seconds=60)
            ok = (
                buggy_res.exit_code != 0
                and not buggy_res.timed_out
                and fixed_res.exit_code == 0
                and not fixed_res.timed_out
            )
            if not ok:
                all_ok = False
            row = {
                "id": entry_id,
                "repo": entry["repo"],
                "fix_commit": entry["fix_commit"],
                "buggy_exit_code": buggy_res.exit_code,
                "buggy_timed_out": buggy_res.timed_out,
                "fixed_exit_code": fixed_res.exit_code,
                "fixed_timed_out": fixed_res.timed_out,
                "valid": ok,
                "buggy_tail": (buggy_res.stdout + "\n" + buggy_res.stderr).strip()[-350:],
                "fixed_tail": (fixed_res.stdout + "\n" + fixed_res.stderr).strip()[-250:],
            }
            print(
                f"  -> valid={ok} (buggy={buggy_res.exit_code}, fixed={fixed_res.exit_code})",
                flush=True,
            )
            results.append(row)
        except Exception as exc:
            all_ok = False
            print(f"  -> ERROR: {type(exc).__name__}: {exc}", flush=True)
            results.append(
                {"id": entry_id, "repo": entry["repo"], "valid": False, "error": str(exc)}
            )

    return results, all_ok


def run_benchmark(
    manifest_path: Path,
    output_path: Path,
    *,
    sandbox: SandboxProvider,
    pace_seconds: float = 12.0,
    max_wall_clock_seconds: float = 180.0,
    use_cache: bool = True,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = json.loads(manifest_path.read_text(encoding="utf-8"))
    settings = Settings().model_copy(update={"llm_max_backoff_retries": 1})
    router = LLMRouter(settings=settings)
    retriever = HybridCodeRetriever(top_k_files=4, max_total_chars=14_000)
    budget = BudgetConfig(
        max_steps=settings.agent_max_steps,
        max_patch_retries=settings.agent_max_patch_retries,
        max_wall_clock_seconds=max_wall_clock_seconds,
        sandbox_timeout_seconds=60,
    )

    rows: list[dict[str, Any]] = []
    anchor_tier_totals: dict[str, int] = {}
    for idx, entry in enumerate(entries):
        entry_id = str(entry["id"])
        cmd = [str(tok) for tok in entry["test_command"]]
        print(
            f"[run {idx + 1}/{len(entries)}] {entry_id} "
            f"({entry['repo']}@{entry['fix_commit'][:8]})",
            flush=True,
        )
        buggy_ws, _fixed_ws = _build_entry_workspaces(entry, use_cache=use_cache)
        cap_res = sandbox.run(buggy_ws, cmd, timeout_seconds=60)
        raw_trace = (cap_res.stdout + "\n" + cap_res.stderr).strip()
        if len(raw_trace) > 16_000:
            raw_trace = raw_trace[:16_000] + "\n... [truncated]"

        bug_anchor_tiers: dict[str, int] = {}
        bug_retry_errors: list[str] = []
        bug_inv_calls = 0
        bug_inv_files: list[str] = []
        bug_inv_skipped: bool | None = None

        def _on_event(
            event_type: str,
            payload: dict[str, Any],
            inv_files: list[str] = bug_inv_files,
            anchor_tiers: dict[str, int] = bug_anchor_tiers,
            retry_errors: list[str] = bug_retry_errors,
        ) -> None:
            nonlocal bug_inv_calls, bug_inv_skipped
            if event_type != "node.completed":
                return
            node_name = payload.get("node")
            if node_name == "investigate":
                bug_inv_skipped = bool(payload.get("skipped", False))
                bug_inv_calls = int(payload.get("tool_calls", 0) or 0)
                raw_files = payload.get("files_inspected")
                if isinstance(raw_files, list):
                    inv_files.extend(str(p) for p in raw_files)
                return
            if node_name != "patch":
                return
            if payload.get("ok"):
                raw_tiers = payload.get("anchor_tiers")
                if isinstance(raw_tiers, dict):
                    for tier, count in raw_tiers.items():
                        key = str(tier)
                        val = int(count)
                        anchor_tiers[key] = anchor_tiers.get(key, 0) + val
            else:
                err = payload.get("error")
                if isinstance(err, str) and err:
                    retry_errors.append(err.splitlines()[0][:180])

        report = FailureReport(
            fixture_id=entry_id,
            raw_trace=raw_trace,
            test_command=cmd,
        )
        result = run_remediation(
            report=report,
            workspace_files=buggy_ws,
            router=router,
            sandbox=sandbox,
            retriever=retriever,
            budget=budget,
            on_event=_on_event,
            sandbox_provider="docker",
            network_disabled=True,
            verify_command=cmd,
            signing_private_key=(
                settings.patchpilot_signing_private_key.get_secret_value()
                if settings.patchpilot_signing_private_key
                else None
            ),
            repo_key=str(entry["repo"]),
        )
        for tier, count in bug_anchor_tiers.items():
            anchor_tier_totals[tier] = anchor_tier_totals.get(tier, 0) + count
        solved = result.status in {
            RunStatus.READY_FOR_PR,
            RunStatus.AWAITING_APPROVAL,
            RunStatus.PR_OPENED,
            RunStatus.VERIFIED,
        }
        pass_at_1 = solved and result.patch_attempts == 1
        reproduced = bool(result.reproduction and result.reproduction.reproduced)
        files_touched = list(result.risk_assessment.files_touched) if result.risk_assessment else []
        tokens_in = sum(u.input_tokens for u in result.usage)
        tokens_out = sum(u.output_tokens for u in result.usage)
        cost_usd = estimate_cost_usd(result.usage)

        row: dict[str, Any] = {
            "id": entry_id,
            "repo": entry["repo"],
            "pr_or_issue_url": entry["pr_or_issue_url"],
            "base_commit": entry["base_commit"],
            "fix_commit": entry["fix_commit"],
            "upstream_changed_files": entry["changed_files_count"],
            "status": result.status.value,
            "solved": solved,
            "pass_at_1": pass_at_1,
            "reproduced": reproduced,
            "patch_attempts": result.patch_attempts,
            "steps": result.steps,
            "elapsed_seconds": round(result.elapsed_seconds, 3),
            "files_touched": files_touched,
            "multi_file_fix": len(files_touched) >= 2,
            "risk_level": result.risk_assessment.level.value if result.risk_assessment else None,
            "risk_reasons": result.risk_assessment.reasons if result.risk_assessment else [],
            "audit": (
                {
                    "approved": result.audit_verdict.approved,
                    "severity": result.audit_verdict.severity,
                    "provider": result.audit_verdict.auditor_provider,
                    "model": result.audit_verdict.auditor_model,
                    "skipped": result.audit_verdict.skipped,
                    "skip_reason": result.audit_verdict.skip_reason,
                }
                if result.audit_verdict
                else None
            ),
            "total_input_tokens": tokens_in,
            "total_output_tokens": tokens_out,
            "estimated_cost_usd": round(cost_usd, 6),
            "investigation_skipped": bug_inv_skipped,
            "investigation_tool_calls": bug_inv_calls,
            "investigation_files": bug_inv_files,
            "anchor_tiers": bug_anchor_tiers,
            "patch_retry_errors": bug_retry_errors,
            "proof_bundle_sha256": (
                result.proof_bundle.bundle_sha256 if result.proof_bundle else None
            ),
            "failure_reason": None if solved else (result.abort_reason or result.status.value),
        }
        rows.append(row)
        print(
            f"  -> {result.status.value} solved={solved} pass@1={pass_at_1} "
            f"attempts={result.patch_attempts} elapsed={result.elapsed_seconds:.2f}s "
            f"inv_tools={bug_inv_calls} tiers={bug_anchor_tiers} files={files_touched} "
            f"cost=${cost_usd:.6f}",
            flush=True,
        )
        if pace_seconds > 0 and idx < len(entries) - 1:
            time.sleep(pace_seconds)

    total = len(rows)
    solved_count = sum(1 for r in rows if r["solved"])
    pass1_count = sum(1 for r in rows if r["pass_at_1"])
    repro_count = sum(1 for r in rows if r["reproduced"])
    multi_count = sum(1 for r in rows if r["solved"] and r["multi_file_fix"])
    latencies = [float(r["elapsed_seconds"]) for r in rows]
    avg_tokens = (
        round(
            sum(int(r["total_input_tokens"]) + int(r["total_output_tokens"]) for r in rows)
            / total
        )
        if total
        else 0
    )
    avg_cost = (
        round(sum(float(r["estimated_cost_usd"]) for r in rows) / total, 6)
        if total
        else 0.0
    )
    summary = {
        "benchmark": output_path.stem,
        "sandbox": "docker (network_disabled=True)",
        "total_bugs": total,
        "solved": (
            f"{(100 * solved_count / total):.1f}% ({solved_count}/{total})" if total else "n/a"
        ),
        "pass_at_1": (
            f"{(100 * pass1_count / total):.1f}% ({pass1_count}/{total})" if total else "n/a"
        ),
        "reproduction_rate": (
            f"{(100 * repro_count / total):.1f}% ({repro_count}/{total})" if total else "n/a"
        ),
        "multi_file_fixes": multi_count,
        "total_investigation_tool_calls": sum(int(r["investigation_tool_calls"]) for r in rows),
        "anchor_tier_totals": anchor_tier_totals,
        "median_latency_seconds": round(statistics.median(latencies), 2) if latencies else 0.0,
        "avg_tokens_per_bug": avg_tokens,
        "avg_estimated_cost_usd": avg_cost,
        "results": rows,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Real upstream open-source Python bug benchmark.")
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--validate", action="store_true", help="Run mandatory pre-validation gate."
    )
    parser.add_argument("--run", action="store_true", help="Run PatchPilot benchmark on manifest.")
    parser.add_argument("--pace-seconds", type=float, default=12.0)
    args = parser.parse_args(argv)

    sandbox = SrcLayoutDockerSandbox(DockerSandboxProvider(SandboxConfig(timeout_seconds=60)))
    if not sandbox.is_available():
        print("Error: Docker sandbox is not available.", file=sys.stderr)
        return 2

    if args.validate:
        _rows, all_ok = validate_manifest(args.manifest, sandbox=sandbox)
        print(f"PRE_VALIDATION_ALL_OK={all_ok}")
        if not all_ok:
            return 1

    if args.run:
        summary = run_benchmark(
            args.manifest,
            args.output,
            sandbox=sandbox,
            pace_seconds=args.pace_seconds,
        )
        print(
            json.dumps(
                {k: v for k, v in summary.items() if k != "results"},
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
