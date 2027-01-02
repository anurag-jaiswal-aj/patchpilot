from __future__ import annotations

import argparse
import asyncio
import json
import math
import statistics
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

REPO_ROOT = Path(__file__).resolve().parents[1]
API_DIR = REPO_ROOT / "apps" / "api"
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

from agent.grader import ExternalPatchError, apply_external_unified_diff  # noqa: E402
from agent.graph import BudgetConfig, run_remediation  # noqa: E402
from agent.languages import detect_language, get_language_adapter  # noqa: E402
from agent.patcher import PatchApplyError, apply_anchored_edits  # noqa: E402
from agent.policy import RepoPolicy  # noqa: E402
from agent.router import LLMRouter  # noqa: E402
from agent.schemas import FailureReport, FileEdit, ModelTask, RunStatus  # noqa: E402
from config import Settings  # noqa: E402
from integrations.github_repo import fetch_public_github_repo  # noqa: E402
from integrations.proof_bundle import estimate_cost_usd  # noqa: E402
from retrieval.hybrid import HybridCodeRetriever  # noqa: E402
from sandbox.base import ExecutionResult, SandboxConfig, SandboxProvider  # noqa: E402
from sandbox.docker_impl import DockerSandboxProvider  # noqa: E402

DEFAULT_MANIFEST = REPO_ROOT / "evals" / "oss_heldout_manifest.json"
DEFAULT_OUTPUT = REPO_ROOT / "evals" / "results" / "heldout_benchmark_v1.json"
_CACHE_DIR = REPO_ROOT / "evals" / ".oss_heldout_cache"

_SINGLE_SHOT_SYSTEM = (
    "You are a concise bug-fixing assistant. Given a failing test trace and the primary "
    "source file, return a minimal fix to the source file only. Never edit test files or "
    "config files. Prefer `path` + `search` + `replace` (or `updated_content` if needed)."
)


class _SingleShotPatch(BaseModel):
    model_config = ConfigDict(frozen=True)

    rationale: str = Field(description="Brief explanation of the fix.")
    edits: list[FileEdit] = Field(min_length=1, description="Minimal source edits.")


class HeldoutDockerSandbox(SandboxProvider):
    """Docker sandbox wrapper adding /workspace/src to PYTHONPATH for src-layout Python repos."""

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
        lang = detect_language(files, command)
        merged_env = dict(env or {})
        if lang == "python" and any(p.startswith("src/") for p in files):
            merged_env.setdefault("PYTHONPATH", "/workspace:/workspace/src")
        return self._inner.run(
            files,
            command,
            timeout_seconds=timeout_seconds,
            env=merged_env or None,
        )


def wilson_ci_95(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Return 95% Wilson score confidence interval (lower, upper) in [0, 1]."""
    if total <= 0:
        return (0.0, 0.0)
    phat = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (phat + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((phat * (1.0 - phat) + z2 / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def _fetch_file_at_ref(repo: str, path: str, ref: str) -> str:
    return subprocess.check_output(
        [
            "gh",
            "api",
            "-H",
            "Accept: application/vnd.github.raw",
            f"repos/{repo}/contents/{path}?ref={ref}",
        ],
        text=True,
    )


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
    repo = str(entry["repo"])
    base_commit = str(entry["base_commit"])
    fix_commit = str(entry["fix_commit"])
    test_files = [str(p) for p in entry["test_files"]]
    src_files = [str(p) for p in entry["source_files"]]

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
        test_cmd = [str(tok) for tok in entry["test_command"]]
        reg_cmd = [str(tok) for tok in entry["regression_command"]]
        print(
            f"[validate] {entry_id} ({entry['repo']}@{entry['fix_commit'][:8]}, "
            f"{entry['commit_date']}) ...",
            flush=True,
        )
        try:
            buggy_ws, fixed_ws = _build_entry_workspaces(entry, use_cache=use_cache)
            buggy_t = sandbox.run(buggy_ws, test_cmd, timeout_seconds=60)
            fixed_t = sandbox.run(fixed_ws, test_cmd, timeout_seconds=60)
            fixed_r = (
                fixed_t
                if reg_cmd == test_cmd
                else sandbox.run(fixed_ws, reg_cmd, timeout_seconds=60)
            )
            ok = (
                buggy_t.exit_code != 0
                and not buggy_t.timed_out
                and fixed_t.exit_code == 0
                and not fixed_t.timed_out
                and fixed_r.exit_code == 0
                and not fixed_r.timed_out
                and bool(buggy_t.network_disabled)
                and bool(fixed_t.network_disabled)
                and bool(fixed_r.network_disabled)
            )
            if not ok:
                all_ok = False
            row = {
                "id": entry_id,
                "repo": entry["repo"],
                "commit_date": entry["commit_date"],
                "buggy_targeted": buggy_t.exit_code,
                "fixed_targeted": fixed_t.exit_code,
                "fixed_regression": fixed_r.exit_code,
                "network_disabled": bool(
                    buggy_t.network_disabled
                    and fixed_t.network_disabled
                    and fixed_r.network_disabled
                ),
                "valid": ok,
                "buggy_tail": (buggy_t.stdout + "\n" + buggy_t.stderr).strip()[-300:],
                "fixed_reg_tail": (fixed_r.stdout + "\n" + fixed_r.stderr).strip()[-300:],
            }
            print(
                f"  -> valid={ok} (buggy_t={buggy_t.exit_code}, fixed_t={fixed_t.exit_code}, "
                f"fixed_r={fixed_r.exit_code}, net_off={row['network_disabled']})",
                flush=True,
            )
            if not ok:
                print(f"     buggy_tail={row['buggy_tail']!r}", flush=True)
                print(f"     fixed_reg_tail={row['fixed_reg_tail']!r}", flush=True)
            results.append(row)
        except Exception as exc:
            all_ok = False
            print(f"  -> ERROR: {type(exc).__name__}: {exc}", flush=True)
            results.append(
                {"id": entry_id, "repo": entry["repo"], "valid": False, "error": str(exc)}
            )

    return results, all_ok


def _build_pinned_router(pinned_model: str, provider: Literal["gemini", "groq"]) -> LLMRouter:
    base = Settings()
    if provider == "gemini":
        settings = base.model_copy(
            update={
                "gemini_triage_model": pinned_model,
                "gemini_patch_model": pinned_model,
                "groq_api_key": None,
                "llm_max_backoff_retries": 2,
                "llm_per_call_timeout_seconds": 30.0,
            }
        )
        return LLMRouter(settings=settings, patch_provider="gemini")
    settings = base.model_copy(
        update={
            "gemini_api_key": None,
            "groq_fallback_model": pinned_model,
            "llm_max_backoff_retries": 2,
            "llm_per_call_timeout_seconds": 30.0,
        }
    )
    return LLMRouter(settings=settings, patch_provider="groq")


def _slice_source_for_single_shot(content: str, max_chars: int = 14_000) -> str:
    if len(content) <= max_chars:
        return content
    return content[:max_chars] + "\n... [truncated to fit context window]"


def _run_single_shot_arm(
    *,
    entry: Mapping[str, Any],
    buggy_ws: dict[str, str],
    raw_trace: str,
    test_cmd: list[str],
    reg_cmd: list[str],
    router: LLMRouter,
    sandbox: SandboxProvider,
    pinned_model: str,
) -> dict[str, Any]:
    started = time.monotonic()
    src_path = str(entry["source_files"][0])
    src_content = buggy_ws.get(src_path, "")
    lang = detect_language(buggy_ws, test_cmd)
    adapter = get_language_adapter(lang)
    prompt = "\n".join(
        [
            "## Failing Test Trace",
            raw_trace[:4000],
            "",
            f"## Source File: {src_path}",
            "```",
            _slice_source_for_single_shot(src_content),
            "```",
        ]
    )
    tokens_in = 0
    tokens_out = 0
    cost_usd = 0.0
    models_used: list[str] = []
    targeted_passed = False
    full_suite_passed = False
    regression_caught = False
    failure_reason: str | None = None

    try:
        resp = router.generate_structured(
            ModelTask.PATCH,
            system_instruction=_SINGLE_SHOT_SYSTEM,
            prompt=prompt,
            schema=_SingleShotPatch,
            deadline=started + 90.0,
        )
        tokens_in = resp.usage.input_tokens
        tokens_out = resp.usage.output_tokens
        cost_usd = estimate_cost_usd([resp.usage])
        models_used.append(f"{resp.usage.provider}/{resp.usage.model}")

        edits = resp.parsed.edits
        try:
            patched_files, unified_diff = apply_anchored_edits(
                buggy_ws, edits, adapter, RepoPolicy()
            )
            del unified_diff
        except PatchApplyError as exc:
            # Also try strict unified diff parser if single-shot returned diff text? No, structured.
            try:
                if (
                    len(edits) == 1
                    and edits[0].updated_content
                    and edits[0].updated_content.startswith("--- ")
                ):
                    patched_files, _d, _t = apply_external_unified_diff(
                        buggy_ws, edits[0].updated_content, adapter, RepoPolicy()
                    )
                else:
                    raise
            except (PatchApplyError, ExternalPatchError):
                failure_reason = f"patch_apply_error: {str(exc).splitlines()[0][:180]}"
                return {
                    "targeted_passed": False,
                    "full_suite_passed": False,
                    "regression_caught": False,
                    "latency_s": round(time.monotonic() - started, 3),
                    "tokens": tokens_in + tokens_out,
                    "est_cost_usd": round(cost_usd, 6),
                    "model_used": ",".join(sorted(set(models_used))) or pinned_model,
                    "failure_reason": failure_reason,
                }

        merged = dict(buggy_ws)
        merged.update(patched_files)
        t_res = sandbox.run(merged, test_cmd, timeout_seconds=60)
        targeted_passed = t_res.exit_code == 0 and not t_res.timed_out
        if targeted_passed:
            r_res = (
                t_res
                if reg_cmd == test_cmd
                else sandbox.run(merged, reg_cmd, timeout_seconds=60)
            )
            full_suite_passed = r_res.exit_code == 0 and not r_res.timed_out
            if not full_suite_passed:
                regression_caught = True
                failure_reason = (
                    f"regression_failed (exit={r_res.exit_code}, timed_out={r_res.timed_out})"
                )
        else:
            failure_reason = (
                f"targeted_failed (exit={t_res.exit_code}, timed_out={t_res.timed_out})"
            )
    except Exception as exc:
        failure_reason = f"{type(exc).__name__}: {str(exc)[:180]}"

    return {
        "targeted_passed": targeted_passed,
        "full_suite_passed": full_suite_passed,
        "regression_caught": regression_caught,
        "latency_s": round(time.monotonic() - started, 3),
        "tokens": tokens_in + tokens_out,
        "est_cost_usd": round(cost_usd, 6),
        "model_used": ",".join(sorted(set(models_used))) or pinned_model,
        "failure_reason": failure_reason,
    }


def _run_patchpilot_arm(
    *,
    entry: Mapping[str, Any],
    buggy_ws: dict[str, str],
    raw_trace: str,
    test_cmd: list[str],
    reg_cmd: list[str],
    router: LLMRouter,
    sandbox: SandboxProvider,
    pinned_model: str,
) -> dict[str, Any]:
    retriever = HybridCodeRetriever(mode="local", top_k_files=4, max_total_chars=14_000)
    budget = BudgetConfig(
        max_steps=13,
        max_patch_retries=3,
        max_wall_clock_seconds=180.0,
        sandbox_timeout_seconds=60,
    )
    report = FailureReport(
        fixture_id=str(entry["id"]),
        raw_trace=raw_trace,
        test_command=test_cmd,
    )
    regression_caught_any = False

    def _on_event(ev_type: str, payload: dict[str, Any]) -> None:
        nonlocal regression_caught_any
        if (
            ev_type == "node.completed"
            and payload.get("node") == "verify"
            and payload.get("regression_failed")
        ):
            regression_caught_any = True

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
        verify_command=test_cmd,
        regression_command=reg_cmd,
        repo_key=str(entry["repo"]),
    )
    solved = result.status in {
        RunStatus.READY_FOR_PR,
        RunStatus.AWAITING_APPROVAL,
        RunStatus.PR_OPENED,
        RunStatus.VERIFIED,
    }
    targeted_passed = bool(
        solved
        or any(
            h.regression_failed or h.verification_passed
            for h in result.history
        )
    )
    models_used = sorted({f"{u.provider}/{u.model}" for u in result.usage})
    tokens_total = sum(u.input_tokens + u.output_tokens for u in result.usage)
    cost_usd = estimate_cost_usd(result.usage)

    return {
        "status": result.status.value,
        "targeted_passed": targeted_passed,
        "full_suite_passed": solved,
        "regression_caught": regression_caught_any,
        "patch_attempts": result.patch_attempts,
        "latency_s": round(result.elapsed_seconds, 3),
        "tokens": tokens_total,
        "est_cost_usd": round(cost_usd, 6),
        "model_used": ",".join(models_used) or pinned_model,
        "failure_reason": None if solved else (result.abort_reason or result.status.value),
    }


def _aggregate_arm(rows: list[dict[str, Any]], key: str) -> dict[str, Any]:
    total = len(rows)
    full_ok = sum(1 for r in rows if r[key]["full_suite_passed"])
    targ_ok = sum(1 for r in rows if r[key]["targeted_passed"])
    reg_caught = sum(1 for r in rows if r[key]["regression_caught"])
    latencies = [float(r[key]["latency_s"]) for r in rows]
    avg_cost = round(sum(float(r[key]["est_cost_usd"]) for r in rows) / total, 6) if total else 0.0
    avg_tok = round(sum(int(r[key]["tokens"]) for r in rows) / total) if total else 0
    return {
        "full_suite_solved": (
            f"{full_ok}/{total} ({(100.0 * full_ok / total):.1f}%)" if total else "n/a"
        ),
        "full_suite_count": full_ok,
        "full_suite_wilson_95": list(wilson_ci_95(full_ok, total)),
        "targeted_passed": (
            f"{targ_ok}/{total} ({(100.0 * targ_ok / total):.1f}%)" if total else "n/a"
        ),
        "targeted_wilson_95": list(wilson_ci_95(targ_ok, total)),
        "regressions_caught": reg_caught,
        "median_latency_s": round(statistics.median(latencies), 2) if latencies else 0.0,
        "avg_tokens": avg_tok,
        "avg_est_cost_usd": avg_cost,
    }


def run_head_to_head(
    manifest_path: Path,
    output_path: Path,
    *,
    sandbox: SandboxProvider,
    pinned_model: str,
    provider: Literal["gemini", "groq"],
    pace_seconds: float = 8.0,
) -> dict[str, Any]:
    entries: list[dict[str, Any]] = json.loads(manifest_path.read_text(encoding="utf-8"))
    router = _build_pinned_router(pinned_model, provider)

    rows: list[dict[str, Any]] = []
    date_counts: dict[str, int] = {}
    for idx, entry in enumerate(entries):
        entry_id = str(entry["id"])
        commit_date = str(entry["commit_date"])
        year = commit_date[:4]
        date_counts[year] = date_counts.get(year, 0) + 1
        test_cmd = [str(tok) for tok in entry["test_command"]]
        reg_cmd = [str(tok) for tok in entry["regression_command"]]

        print(
            f"[{idx + 1}/{len(entries)}] {entry_id} "
            f"({entry['repo']}@{entry['fix_commit'][:8]}, {commit_date})",
            flush=True,
        )
        buggy_ws, _fixed_ws = _build_entry_workspaces(entry, use_cache=True)
        cap_res = sandbox.run(buggy_ws, test_cmd, timeout_seconds=60)
        raw_trace = (cap_res.stdout + "\n" + cap_res.stderr).strip()
        if len(raw_trace) > 16_000:
            raw_trace = raw_trace[:16_000] + "\n... [truncated]"

        single_res = _run_single_shot_arm(
            entry=entry,
            buggy_ws=buggy_ws,
            raw_trace=raw_trace,
            test_cmd=test_cmd,
            reg_cmd=reg_cmd,
            router=router,
            sandbox=sandbox,
            pinned_model=pinned_model,
        )
        print(
            f"  [single_shot] full={single_res['full_suite_passed']} "
            f"targ={single_res['targeted_passed']} reg_caught={single_res['regression_caught']} "
            f"t={single_res['latency_s']}s tok={single_res['tokens']} "
            f"reason={single_res['failure_reason']}",
            flush=True,
        )
        if pace_seconds > 0:
            time.sleep(pace_seconds)

        pp_res = _run_patchpilot_arm(
            entry=entry,
            buggy_ws=buggy_ws,
            raw_trace=raw_trace,
            test_cmd=test_cmd,
            reg_cmd=reg_cmd,
            router=router,
            sandbox=sandbox,
            pinned_model=pinned_model,
        )
        print(
            f"  [patchpilot]  full={pp_res['full_suite_passed']} "
            f"targ={pp_res['targeted_passed']} reg_caught={pp_res['regression_caught']} "
            f"attempts={pp_res['patch_attempts']} t={pp_res['latency_s']}s tok={pp_res['tokens']} "
            f"reason={pp_res['failure_reason']}",
            flush=True,
        )

        rows.append(
            {
                "id": entry_id,
                "repo": entry["repo"],
                "language": entry["language"],
                "commit_date": commit_date,
                "fix_commit": entry["fix_commit"],
                "pr_or_issue_url": entry["pr_or_issue_url"],
                "regression_scope": entry.get("regression_scope", "full_suite"),
                "single_shot": single_res,
                "patchpilot": pp_res,
            }
        )
        if pace_seconds > 0 and idx < len(entries) - 1:
            time.sleep(pace_seconds)

    post_2025 = sum(1 for r in rows if str(r["commit_date"]) >= "2025-01-01")
    summary = {
        "benchmark": "heldout_benchmark_v1",
        "manifest": str(manifest_path.relative_to(REPO_ROOT)),
        "pinned_provider": provider,
        "pinned_model": pinned_model,
        "sandbox": "docker (network_disabled=True / network_mode=none)",
        "total_bugs": len(rows),
        "python_bugs": sum(1 for r in rows if r["language"] == "python"),
        "node_bugs": sum(1 for r in rows if r["language"] == "node"),
        "commit_year_distribution": dict(sorted(date_counts.items())),
        "commits_since_2025": post_2025,
        "single_shot": _aggregate_arm(rows, "single_shot"),
        "patchpilot": _aggregate_arm(rows, "patchpilot"),
        "results": rows,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Strictly held-out head-to-head OSS benchmark (PatchPilot vs Single-Shot)."
    )
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--provider", choices=("gemini", "groq"), default="gemini")
    parser.add_argument("--model", type=str, default="gemini-3.5-flash-lite")
    parser.add_argument("--pace-seconds", type=float, default=6.0)
    args = parser.parse_args(argv)

    sandbox = HeldoutDockerSandbox(DockerSandboxProvider(SandboxConfig(timeout_seconds=60)))
    if not sandbox.is_available():
        print("Error: Docker sandbox is not available.", file=sys.stderr)
        return 2

    if args.validate:
        _rows, all_ok = validate_manifest(args.manifest, sandbox=sandbox)
        print(f"PRE_VALIDATION_ALL_OK={all_ok}")
        if not all_ok:
            return 1

    if args.run:
        summary = run_head_to_head(
            args.manifest,
            args.output,
            sandbox=sandbox,
            pinned_model=args.model,
            provider=args.provider,
            pace_seconds=args.pace_seconds,
        )
        print(json.dumps({k: v for k, v in summary.items() if k != "results"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
