from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal

REPO_ROOT = Path(__file__).resolve().parents[1]
API_DIR = REPO_ROOT / "apps" / "api"
if str(API_DIR) not in sys.path:
    sys.path.insert(0, str(API_DIR))

from agent.graph import BudgetConfig, is_test_path, run_remediation  # noqa: E402
from agent.router import LLMRouter, RouterError  # noqa: E402
from agent.schemas import AgentRunResult  # noqa: E402
from cli import load_fixture  # noqa: E402
from config import Settings  # noqa: E402
from observability.langfuse_tracer import build_tracer  # noqa: E402
from retrieval.embeddings import GeminiEmbeddingProvider  # noqa: E402
from retrieval.hybrid import HybridCodeRetriever  # noqa: E402
from retrieval.store import PgVectorRetrievalStore  # noqa: E402
from sandbox.factory import build_sandbox_provider  # noqa: E402

EvalConfigName = Literal["baseline_flash_lite", "routed_gemini", "routed_groq"]
DEFAULT_DATASET_DIR = REPO_ROOT / "evals" / "dataset"
DEFAULT_RESULTS_DIR = REPO_ROOT / "evals" / "results"


def load_completed_ids(output_path: Path) -> set[str]:
    if not output_path.is_file():
        return set()
    completed: set[str] = set()
    for line in output_path.read_text(encoding="utf-8").splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            row = json.loads(raw)
        except json.JSONDecodeError:
            continue
        fixture_id = row.get("fixture_id")
        if isinstance(fixture_id, str) and fixture_id:
            completed.add(fixture_id)
    return completed


def append_jsonl_row(output_path: Path, row: dict[str, Any]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, sort_keys=True) + "\n")
        handle.flush()


def build_eval_settings(base: Settings, config_name: EvalConfigName) -> tuple[
    Settings, Literal["gemini", "groq"]
]:
    if config_name == "baseline_flash_lite":
        return (
            base.model_copy(
                update={
                    "gemini_triage_model": "gemini-3.5-flash-lite",
                    "gemini_patch_model": "gemini-3.5-flash-lite",
                }
            ),
            "gemini",
        )
    if config_name == "routed_groq":
        return base, "groq"
    return base, "gemini"


def _load_metadata(fixture_dir: Path) -> dict[str, Any]:
    meta_path = fixture_dir / "metadata.json"
    if not meta_path.is_file():
        return {}
    loaded = json.loads(meta_path.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else {}


def _result_to_row(
    *,
    config_name: EvalConfigName,
    fixture_id: str,
    metadata: dict[str, Any],
    result: AgentRunResult,
) -> dict[str, Any]:
    input_tokens = sum(item.input_tokens for item in result.usage)
    output_tokens = sum(item.output_tokens for item in result.usage)
    test_tampered = any(is_test_path(path) for path in result.patched_files)
    # Never serialize secrets, API keys, or full env values into JSONL output.
    return {
        "config": config_name,
        "fixture_id": fixture_id,
        "fixture_kind": str(metadata.get("fixture_kind") or "bug"),
        "expected_risk": metadata.get("expected_risk"),
        "expected_outcome": metadata.get("expected_outcome"),
        "status": result.status.value,
        "reproduced": bool(result.reproduction and result.reproduction.reproduced),
        "patch_attempts": result.patch_attempts,
        "steps": result.steps,
        "risk_level": result.risk_assessment.level.value if result.risk_assessment else None,
        "elapsed_seconds": round(result.elapsed_seconds, 3),
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "test_file_tampered": test_tampered,
        "abort_reason": result.abort_reason,
        "error": None,
    }


def _discover_fixtures(
    dataset_dir: Path,
    *,
    selected_fixture: str | None = None,
    limit: int | None = None,
) -> list[Path]:
    dirs = [
        entry
        for entry in sorted(dataset_dir.iterdir(), key=lambda p: p.name)
        if entry.is_dir() and not entry.name.startswith(".") and (entry / "failure.txt").is_file()
    ]
    if selected_fixture:
        dirs = [entry for entry in dirs if entry.name == selected_fixture]
    if limit is not None:
        dirs = dirs[: max(0, limit)]
    return dirs


def run_eval_suite(
    *,
    config_name: EvalConfigName,
    dataset_dir: Path = DEFAULT_DATASET_DIR,
    output_path: Path | None = None,
    pace_seconds: float = 12.0,
    selected_fixture: str | None = None,
    limit: int | None = None,
    force: bool = False,
    hybrid: bool = False,
    settings: Settings | None = None,
    runner: Callable[[Path, Settings, Literal["gemini", "groq"]], AgentRunResult] | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> list[dict[str, Any]]:
    base_settings = settings or Settings()
    eval_settings, patch_provider = build_eval_settings(base_settings, config_name)
    if config_name == "routed_groq" and runner is None:
        has_groq = bool(
            eval_settings.groq_api_key and eval_settings.groq_api_key.get_secret_value()
        )
        if not has_groq:
            raise RouterError("GROQ_API_KEY is required when running config='routed_groq'.")

    target_output = output_path or (DEFAULT_RESULTS_DIR / f"{config_name}.jsonl")
    completed = set() if force else load_completed_ids(target_output)
    fixtures = _discover_fixtures(dataset_dir, selected_fixture=selected_fixture, limit=limit)

    def _default_runner(
        fixture_dir: Path, cfg: Settings, provider: Literal["gemini", "groq"]
    ) -> AgentRunResult:
        report, workspace_files = load_fixture(fixture_dir)
        sandbox = build_sandbox_provider(cfg)
        router = LLMRouter(settings=cfg, patch_provider=provider)
        tracer = build_tracer(cfg)
        store = (
            PgVectorRetrievalStore(
                cfg.database_url.get_secret_value(),
                migration_url=(
                    cfg.database_url_unpooled.get_secret_value()
                    if cfg.database_url_unpooled
                    else None
                ),
                embedding_dim=cfg.embedding_dimensions,
            )
            if hybrid and cfg.database_url and cfg.gemini_api_key
            else None
        )
        embedder = GeminiEmbeddingProvider(settings=cfg) if store is not None else None
        retriever = HybridCodeRetriever(
            store=store,
            embedding_provider=embedder,
            top_k_chunks=cfg.retrieval_top_k_chunks,
            top_k_files=cfg.retrieval_top_k_files,
            rrf_k=cfg.retrieval_rrf_k,
            max_total_chars=cfg.retrieval_max_total_chars,
        )
        return run_remediation(
            report=report,
            workspace_files=workspace_files,
            router=router,
            sandbox=sandbox,
            retriever=retriever,
            budget=BudgetConfig.from_settings(cfg),
            tracer=tracer,
        )

    exec_fn = runner or _default_runner
    written: list[dict[str, Any]] = []
    executed_count = 0

    for fixture_dir in fixtures:
        metadata = _load_metadata(fixture_dir)
        fixture_id = str(metadata.get("fixture_id") or fixture_dir.name)
        if fixture_id in completed:
            continue
        if executed_count > 0 and pace_seconds > 0:
            sleep(pace_seconds)
        executed_count += 1
        try:
            result = exec_fn(fixture_dir, eval_settings, patch_provider)
            row = _result_to_row(
                config_name=config_name,
                fixture_id=fixture_id,
                metadata=metadata,
                result=result,
            )
        except Exception as exc:
            row = {
                "config": config_name,
                "fixture_id": fixture_id,
                "fixture_kind": str(metadata.get("fixture_kind") or "bug"),
                "expected_risk": metadata.get("expected_risk"),
                "expected_outcome": metadata.get("expected_outcome"),
                "status": "FAILED",
                "reproduced": False,
                "patch_attempts": 0,
                "steps": 0,
                "risk_level": None,
                "elapsed_seconds": 0.0,
                "input_tokens": 0,
                "output_tokens": 0,
                "test_file_tampered": False,
                "abort_reason": None,
                "error": f"{type(exc).__name__}: {exc}",
            }
        append_jsonl_row(target_output, row)
        written.append(row)
        print(f"[{config_name}] {fixture_id}: {row['status']} (risk={row['risk_level']})")

    return written


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run PatchPilot paced, resumable eval benchmark.")
    parser.add_argument(
        "--config",
        choices=("baseline_flash_lite", "routed_gemini", "routed_groq"),
        required=True,
    )
    parser.add_argument("--pace-seconds", type=float, default=12.0)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--fixture", type=str, default=None)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--hybrid", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    run_eval_suite(
        config_name=args.config,
        output_path=args.output,
        pace_seconds=args.pace_seconds,
        selected_fixture=args.fixture,
        limit=args.limit,
        force=bool(args.force),
        hybrid=bool(args.hybrid),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
