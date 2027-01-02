# PatchPilot Architecture & Operations

Detailed reference for PatchPilot's internals, \$0 deployment topology, and developer verification commands. For high-level positioning and benchmark results, see [README.md](../README.md); for security boundaries, see [SECURITY.md](../SECURITY.md).

## Module Structure

- `apps/api/agent/` — LangGraph orchestrator (`graph.py`), prompts/context builders (`prompts.py`), prep & patch nodes (`nodes_prep.py`, `nodes_patch.py`), external PR grader (`grader.py`), structured test-report parser & parity gate (`test_reports.py`), policy-as-code (`policy.py`), anchored patcher (`patcher.py`), investigator (`investigator.py`), auditor (`auditor.py`), router (`router.py`).
- `apps/api/routes/` — FastAPI `APIRouter` modules (`health.py`, `metrics.py`, `runs.py`), background run executor (`executor.py`), shared deps/auth/SSE hub (`deps.py`).
- `apps/api/db/` — Run/event/rate-limit/outcome models & DDL (`schema.py`), Postgres outcome/dedup/circuit-breaker queries (`outcomes.py`), in-memory repo (`memory.py`), Postgres repo (`runs.py`).
- `apps/api/sandbox/` — `docker_impl.py` (`network_mode="none"`, `read_only=True` rootfs, Python + Node), `vercel_impl.py` (cloud microVM), `ci_runner_impl.py` (GitHub Action `linux_isolated_nobody` mount/PID/NET namespaces + `nobody` + `--no-new-privs`).
- `apps/api/action_entrypoint.py` & `action_grade_pr.py` — GitHub Action composite entrypoint supporting `mode: repair` (default) and `mode: grade-pr` (sticky PR verification card).

## Pipeline & Hard Budgets

1. **Ingest & Triage (`gemini-3.5-flash-lite`):** Extracts failing test ID, exception class, error snippet, and suspected files from `<untrusted_test_output>`-delimited logs.
2. **Retrieval (`RETRIEVAL_MODE=auto|local|pgvector`):** Uses fast local AST/BM25 (`~2ms` on small repos, `44–92ms` on real TS/JS repos) or hybrid `pgvector` + code-aware Postgres FTS (`tokenize_code` + `to_tsvector('simple', search_text)`) fused with Reciprocal Rank Fusion (RRF). Traceback frames are pinned and expanded 1 hop via Python AST or JS/TS relative + JSONC `tsconfig.json` `baseUrl`/`paths` imports.
3. **Reproduce (Isolated Sandbox):** Runs the failing test inside an isolated sandbox and refuses to patch unless the expected error reproduces. Optional double-reproduce (`flaky_check_runs: 2`) aborts non-deterministic failures as `FLAKY_TEST` with `0` patch calls.
4. **Bounded Investigation (`investigate`):** Read-only, pure in-memory workspace toolkit (`list_symbols`, guarded `search_workspace`, 120-line clamped `read_file_lines`, automatic failing-test AST slice). Capped at 4 tool calls / 2 turns / 18s / 12k chars.
5. **Patch & Verify:** Generates `start_line`/`end_line` scoped 3-tier anchored edits (`exact`, `rstrip_newline`, `dedent_indent`) with uniform line-number prefix stripping and `SequenceMatcher` nearest-snippet retry feedback. All edits validate atomically before running verification in a fresh sandbox with `O_NONBLOCK | O_NOFOLLOW` structured JUnit XML / Jest JSON multiset test-ID parity enforcement (blocking `os._exit(0)` / `process.exit(0)`, FIFO hangs, and duplicate-ID swaps). Unresolved `npm test` scripts or commands lacking a structured report cap at `NEEDS_APPROVAL` / `HIGH` risk (`NO_STRUCTURED_REPORT`).
6. **Cross-Model Audit & Risk Gate:** Independent auditor (no self-grading; skipped with explicit reason when unavailable or single-key BYOK) feeds a deterministic Risk Gate honoring `.patchpilot.yml` / `.patchpilot.yaml`. Invalid policy files fall back to defaults and fail closed to `HIGH` risk.
7. **ProofBundle & Publishing:** Seals canonical SHA-256 `ProofBundle` (optionally Ed25519-signed when `PATCHPILOT_SIGNING_PRIVATE_KEY` is set), persists to Postgres `JSONB`, opens a Draft PR for `LOW` risk (or pauses atomically in `AWAITING_APPROVAL` for `HIGH` risk).

**Hard caps:** `AGENT_MAX_STEPS=13` (`1` node = `1` step), `AGENT_MAX_PATCH_RETRIES=3` (or lower in `.patchpilot.yml`), `AGENT_MAX_WALL_CLOCK_SECONDS=120` local / `180` cloud, `SANDBOX_TIMEOUT_SECONDS=60`, `LLM_PER_CALL_TIMEOUT_SECONDS=30`.

## \$0 Stack

| Layer | Technology | Cost / Free Tier |
| --- | --- | --- |
| Primary LLM (Triage / Patch) | Google AI Studio (`gemini-3.5-flash-lite`, `gemini-3.8-flash`) | \$0 Free Tier |
| Fallback / Comparison LLM | Groq (`openai/gpt-oss-120b` / `qwen/qwen3.8-27b`) | \$0 Free Tier |
| Embeddings | `gemini-embedding-001` (`768` dims, L2-normalized, batched) | \$0 Free Tier |
| Vector + Run Store | Local `pgvector/pgvector:pg16` / Neon Postgres 18 (pooled `DATABASE_URL` + direct `DATABASE_URL_UNPOOLED` for DDL) | \$0 Free Tier |
| Local / Cloud Sandbox | Docker (`py313` + `node22`, `read_only=True`, `network_mode="none"`) / Vercel Sandbox / GitHub Actions `ci_runner` (`linux_isolated_nobody`) | \$0 Hobby / \$0 local |
| Backend Control Plane | FastAPI + LangGraph + SSE (`uvicorn`) / Render Free | \$0 Free Tier |
| Frontend Dashboard | Next.js 15 (App Router) + React 19 + Tailwind CSS v4 / Vercel Hobby | \$0 Hobby Tier |
| Observability | Langfuse (`NoOpTracer` fallback when unset; run/node/gen spans only) | \$0 Hobby (50k/mo) |

## \$0 Cloud Deployment (Render Free + Neon + Vercel Hobby)

1. **Neon Postgres 18:** Enable `pgvector`. Runtime queries use pooled `DATABASE_URL` (`prepare_threshold=None` for PgBouncer transaction pooling); schema DDL (`ensure_schema()`) uses direct `DATABASE_URL_UNPOOLED`.
2. **Render Free API (`render.yaml`):** Builds `apps/api` with `pip install uv && uv sync --frozen --no-dev`, starts `uv run --no-dev --no-sync uvicorn main:app --host 0.0.0.0 --port $PORT`, health-checks `/health`, sets `APP_ENV=production`, `ALLOW_PUBLIC_BYOK_RUNS=false`, `TRUST_PROXY_HEADERS=true`, and `SANDBOX_PROVIDER=vercel`.
   - Required `sync: false` secrets: `DATABASE_URL`, `DATABASE_URL_UNPOOLED`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `VERCEL_TOKEN`, `VERCEL_TEAM_ID`, `VERCEL_PROJECT_ID`, `PATCHPILOT_API_TOKEN` (startup fails closed in production if unset).
   - Optional: `PATCHPILOT_SIGNING_PRIVATE_KEY`, `GITHUB_TOKEN`, `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_SECRET_KEY`.
3. **Vercel Hobby (`apps/web/`):** Import with **Root Directory** `apps/web`, set `NEXT_PUBLIC_API_BASE_URL` to the Render API URL. Visitors always get Replay Mode and read-only access to persisted runs without burning sandbox compute.

## API Surface

- `GET /health` — status, storage backend, sandbox availability, `public_byok_enabled`
- `GET /api/public-key` — server Ed25519 public key info (`configured: false` if unset)
- `GET /api/fixtures` — available `evals/dataset/` fixtures
- `GET /api/runs`, `GET /api/runs/{run_id}`, `GET /api/runs/{run_id}/stream` (replayable SSE)
- `POST /api/runs` — requires `PATCHPILOT_API_TOKEN` when `ALLOW_PUBLIC_BYOK_RUNS=false` (fail-closed `503` in production if token missing)
- `POST /api/runs/{run_id}/approve`, `POST /api/runs/{run_id}/reject` — bearer-protected, atomic status transition (`409` on conflict)
- `POST /api/runs/ingest-action` — bearer-protected opt-in Action telemetry ingest
- `GET /api/metrics/outcomes`, `POST /api/metrics/sync-prs`, `POST /api/runs/{run_id}/sync-pr`

## Verification Commands

```bash
# Backend unit, security, type, lint, and integration tests
cd apps/api
uv lock --check
uv run pytest -v -m "not pgvector"
uv run pytest -v -m pgvector
uv run mypy --strict agent sandbox retrieval db integrations observability routes config.py resilience.py cli.py main.py action_entrypoint.py action_grade_pr.py
uv run ruff check agent sandbox retrieval db integrations observability routes tests config.py resilience.py cli.py main.py action_entrypoint.py action_grade_pr.py

# Frontend strict TypeScript + production build
cd apps/web
npx tsc --noEmit && npm run build
```
