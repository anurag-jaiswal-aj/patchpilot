# PatchPilot

[![Live Control Plane](https://img.shields.io/badge/Live%20Control%20Plane-patchpilot.anuragjaiswal.me-10b981?style=for-the-badge)](https://patchpilot.anuragjaiswal.me)
[![FastAPI SSE API](https://img.shields.io/badge/API-Render%20Free-0ea5e9?style=for-the-badge)](https://patchpilot-api-8jx8.onrender.com/health)
[![GitHub Action v1](https://img.shields.io/badge/GitHub%20Action-v1-111111?style=for-the-badge&logo=github)](action.yml)

- **Control Plane (Live + Instant Replay Mode):** https://patchpilot.anuragjaiswal.me
- **FastAPI SSE API:** https://patchpilot-api-8jx8.onrender.com (`/health`, `/api/fixtures`, `/api/runs`, `/api/metrics/outcomes`, `/api/public-key`)
- **Live Proof-Carrying Draft PR Examples:** [Python `pull/2`](https://github.com/anurag-jaiswal-aj/patchpilot-action-demo/pull/2) (`network_disabled: true`, `isolation_mode: linux_netns`) & [early `pull/1`](https://github.com/anurag-jaiswal-aj/patchpilot-action-demo/pull/1) (opened autonomously by `anurag-jaiswal-aj/patchpilot@v1`)

Autonomous **multi-language** (Python `pytest` + TypeScript/JavaScript `vitest`, `jest`, `node --test`) CI & production incident remediation agent built on a strict **\$0 stack** (`v1.7.0`).

PatchPilot ingests a failing test trace, retrieves relevant source files using local-first AST/BM25 (`~2ms` on small repos, `44–92ms` on real TS/JS repos) or hybrid `pgvector` + code-aware FTS + RRF with traceback-pinning and 1-hop import-graph expansion (including JSONC `tsconfig.json` path aliases), **reproduces the exact failure inside an isolated sandbox before generating any patch**, runs bounded read-only investigation (`investigate`), applies line-scoped 3-tier anchored patches under hard step/retry/time budgets, verifies in a fresh sandbox, executes an independent cross-model audit, emits **Ed25519-signed `ProofBundle` cards**, tracks live GitHub PR merge outcomes, and either opens a Draft PR or pauses for Human-in-the-Loop (HITL) approval.

**Verified on 16 real upstream open-source bug-fix commits (`4/10` Python + `3/6` TS/JS):** **`7/16` solved (`43.8%`)**, **`14/16` valid patches (`87.5%`)**, **`16/16` reproduced (`100.0%`)** on a \$0 free-tier LLM stack (see full benchmark tables below).

![PatchPilot Control Plane Demo](docs/demo.gif)

---

## Architecture

```mermaid
flowchart LR
    A[Failure Trace / Webhook] --> B[Ingest<br/>gemini-3.5-flash-lite]
    B --> C[Hybrid Retrieve<br/>AST + pgvector + FTS + RRF]
    C --> D[Reproduce<br/>Docker / Vercel Sandbox / E2B / CI Runner]
    D -- "mismatch / pass / timeout" --> X[Abort: REPRODUCTION_FAILED]
    D -- "flaky 2nd run passes" --> FX[Abort: FLAKY_TEST]
    D -- "exact error reproduced" --> E[Patch<br/>gemini-3.8-flash / Groq]
    E --> F[Verify<br/>Fresh Isolated Sandbox]
    F -- "failed & retries < eff_max & steps_rem >= 4" --> E
    F -- "passed" --> AU[Cross-Model Audit<br/>No Self-Grading]
    AU --> G[Risk Gate + ProofBundle<br/>.patchpilot.yml + SHA-256]
    G -- "LOW" --> H[READY_FOR_PR -> Draft PR]
    G -- "HIGH" --> I[AWAITING_APPROVAL -> HITL]
    I -- "Approve (atomic)" --> H
    I -- "Reject (atomic)" --> J[REJECTED]
```

---

## Core Engineering Guarantees

- **Reproduce-Before-Fix:** Patch generation is structurally blocked unless a failing test reproduces the expected exception inside an isolated sandbox. Unreproducible/flaky incidents abort cleanly with `0` patch calls.
- **Multi-Language Sandbox Isolation & Zero-Trust Quarantine:** Untrusted code never executes on the host API process. Four `SandboxProvider` backends support Python (`pytest`) and TypeScript/JavaScript (`vitest`, `jest`, `node --test`) with path-traversal guards, `64 KiB` output caps, `<= 60s` timeouts, two-phase dependency quarantine (Python `--only-binary :all:`, Node `--ignore-scripts --legacy-peer-deps`), and guaranteed cleanup:
  - **Local (`docker`):** `patchpilot-sandbox:py313` (`256m`/`64` PIDs, `network_disabled=True`) and `patchpilot-sandbox:node22` (two-phase named-volume quarantine, `network_mode="none"`, `512m`/`128` PIDs, read-only package symlinks inside writable `/workspace/node_modules`).
  - **Cloud Production (`vercel`):** Vercel Sandbox (`vercel/sandbox/python:3.14` / Node 22, `persistent=False`, `destroy=True`) — installs quarantined dependencies on a clean empty microVM first, locks `NetworkPolicy.deny_all()`, and **only then** uploads untrusted `workspace_files` with a minimal scrubbed env.
  - **Cloud Alternative (`e2b`):** E2B Firecracker microVMs (`allow_internet_access=False`, `sandbox.kill()` in `finally`).
  - **GitHub Action (`ci_runner`):** Ephemeral GitHub Actions runners only (`GITHUB_ACTIONS=true`; forbidden in FastAPI). Temp directory copy, secret-scrubbed allowlist env, **Linux kernel network namespace isolation (`unshare --net` / `sudo -n unshare --net -- setpriv`, recorded honestly as `isolation_mode: linux_netns` with `network_disabled: true`)**, consumer runtime preservation, process-group `SIGKILL` on timeout, and honest fallback to `host_process` if netns is unavailable.
- **Hard Budgets & Bounded Investigation:** Max `13` graph steps (`1` node = `1` step), bounded read-only `investigate` loop (max 4 calls / 2 turns / 18s / 12k chars), `start_line`/`end_line` scoped 3-tier anchor matching, max `3` patch retries (or lower via `.patchpilot.yml`), and `120s` local / `180s` cloud wall-clock cap.
- **Policy-as-Code, Flaky Guard, Auditor & Ed25519 Proof Bundles:** Optional `.patchpilot.yml` / `.patchpilot.yaml` enforces custom churn thresholds, `require_approval_paths`, `forbidden_paths`, `require_network_isolation`, `max_retries`, `flaky_check_runs`, and `strict_audit` (invalid policy files fall back to defaults and fail closed to `HIGH` risk). Verified patches undergo independent cross-model diff auditing (no self-grading) and emit tamper-evident canonical SHA-256 + **Ed25519-signed `ProofBundle`** cards (`GET /api/public-key`, `patchpilot verify-proof`).
- **Two-Layer Prompt-Injection Defense:** Untrusted traces, stdout, and stderr are escaped and delimited in `<untrusted_test_output>...</untrusted_test_output>` tags with explicit data-only system instructions, backed by deterministic `validate_patch_edits` checks refusing test-file, lockfile, config, and `.patchpilot.yml` edits plus path traversal.
- **Atomic HITL, Live PR Outcome Sync & Zero-Jank SSE:** Conditional `UPDATE ... WHERE status = ANY(...)` prevents duplicate PRs under concurrent `approve`/`reject` requests. Every graph event is persisted synchronously with gap-free monotonic `seq` via `pg_advisory_xact_lock` before broadcast to live SSE queues. The dashboard probes `/health` cleanly before booting into Live Mode (zero Replay-first flash), displays `by_language` telemetry, and supports opt-in GitHub Action ingest (`POST /api/runs/ingest-action`) + rate-limited bulk PR sync (`POST /api/metrics/sync-prs`).
- **\$0 Free-Tier Resilience:** In-process token-bucket rate limiters, per-call HTTP timeouts clamped to remaining deadline, hidden SDK retries disabled (`attempts=1`, `max_retries=0`), capped exponential backoff + jitter on `429`/`5xx`/timeouts, Groq fallback, and single-key Gemini downgrade fallback.

---

## \$0 Stack

| Layer | Technology | Cost / Free Tier |
| --- | --- | --- |
| Primary LLM (Triage / Patch) | Google AI Studio (`gemini-3.5-flash-lite`, `gemini-3.8-flash`) | \$0 Free Tier |
| Fallback / Comparison LLM | Groq (`openai/gpt-oss-120b` / `qwen/qwen3.8-27b`) | \$0 Free Tier |
| Embeddings | `gemini-embedding-001` (`768` dims, L2-normalized, batched) | \$0 Free Tier |
| Vector + Run Store | Local `pgvector/pgvector:pg16` / Neon Postgres 18 (pooled `DATABASE_URL` + direct `DATABASE_URL_UNPOOLED` for DDL) | \$0 Free Tier |
| Local / Cloud Sandbox | Docker Engine / **Vercel Sandbox** (`vercel/sandbox/python:3.14`) / E2B / GitHub Actions `ci_runner` | \$0 Hobby / \$0 local |
| Backend Control Plane | FastAPI + LangGraph + SSE (`uvicorn`) / Render Free | \$0 Free Tier |
| Frontend Dashboard | Next.js 15 (App Router) + React 19 + Tailwind CSS v4 / Vercel Hobby | \$0 Hobby Tier |
| Observability | Langfuse (`NoOpTracer` fallback when unset; run/node/gen spans only) | \$0 Hobby (50k/mo) |

---

## Install as a 10-Line GitHub Action

Drop PatchPilot onto any failing Python CI workflow (see [docs/examples/patchpilot-workflow.yml](docs/examples/patchpilot-workflow.yml)):

```yaml
permissions:
  contents: write
  pull-requests: write

# Add after your pytest step:
- if: failure()
  uses: anurag-jaiswal-aj/patchpilot@v1
  with:
    gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
    groq-api-key: ${{ secrets.GROQ_API_KEY }} # optional fallback & cross-model auditor
    github-token: ${{ github.token }}
    test-command: "pytest -q"
```

- **Target Python isolation:** PatchPilot captures your runner's `python3`, `PATH`, and `VIRTUAL_ENV` via step outputs (without mutating `$GITHUB_ENV`) before launching its own `uv` environment, then executes tests inside a temp copy with secret env vars scrubbed (`GEMINI_API_KEY`, `GROQ_API_KEY`, `GITHUB_TOKEN`, etc.).
- **Honest isolation proofs:** Because GitHub Actions runner VMs allow outbound networking, `ci_runner` records `network_disabled: false` inside the `ProofBundle` (whereas Docker, Vercel Sandbox, and E2B record `network_disabled: true`).
- **Strict HITL safety:** `LOW`-risk verified patches open a Draft PR automatically with a Proof-Carrying PR Card. `HIGH`-risk patches **never** auto-open a PR — PatchPilot saves `.patchpilot/remediation.patch` and renders the full Proof Card + diff preview inside `$GITHUB_STEP_SUMMARY`.
- **Policy-as-Code:** Add an optional `.patchpilot.yml` (or `.patchpilot.yaml`) at your repo root to customize `max_files_touched`, `max_lines_changed`, `max_lines_deleted`, `require_approval_paths`, `forbidden_paths`, `max_retries`, `flaky_check_runs`, and `strict_audit`.
- **Available release tags:** `@v1` (floating major tag) and pinned versions (`@v1.0.0`, `@v1.0.1`, `@v1.5.0`, `@v1.6.0`, `@v1.7.0`).
- **Opt-in Control Plane telemetry:** Pass `control-plane-url` and `control-plane-token` to POST sanitized `ProofBundle` + Draft PR metadata to `POST /api/runs/ingest-action` (best-effort, 10s timeout, never fails CI).

---

## Local Quickstart

### 1. Configure `.env`
```bash
cp .env.example .env
# Add GEMINI_API_KEY (and optionally GROQ_API_KEY, GITHUB_TOKEN, LANGFUSE_*)
```

### 2. Start Local `pgvector` Postgres
```bash
docker compose up -d postgres
```
*(If port `5432` is already occupied locally, set `POSTGRES_PORT=5434` and update `DATABASE_URL` port in `.env`.)*

### 3. Build Sandbox Image
```bash
docker build -t patchpilot-sandbox:py313 -f apps/api/sandbox/Dockerfile.sandbox apps/api/sandbox
```

### 4. Run CLI Remediation Loop
```bash
cd apps/api
uv sync
# Eval fixtures
uv run python -m cli --fixture ../../evals/dataset/sample_bug_01
uv run python -m cli --fixture ../../evals/dataset/sample_bug_02 --hybrid
# Any real Python repository (captures failure automatically if --failure-log is omitted)
uv run python -m cli --repo /path/to/repo --test-command "pytest -q" --flaky-check
# Optional cloud sandbox override
uv run python -m cli --fixture ../../evals/dataset/sample_bug_01 --sandbox vercel
```

### 5. Run Control Plane & Dashboard
```bash
# Terminal 1 — FastAPI SSE API
cd apps/api && uv run uvicorn main:app --host 127.0.0.1 --port 8000

# Terminal 2 — Next.js Control Plane (Replay Mode works even if API is stopped)
cd apps/web && npm install && npm run dev
```

---

## Replay Mode (Zero-Cold-Start Demo)

If the FastAPI backend is offline (for example when a Render Free instance is sleeping) or has zero persisted runs, `apps/web/` automatically switches to **Replay Mode** with two bundled static traces featuring canonically valid SHA-256 `ProofBundle` cards and Cross-Model Audit verdicts:
- **`sample_bug_01` (`LOW`, `READY_FOR_PR`):** billing shipping boundary fix (`src/billing.py`, `+3/-3`, `APPROVED · LOW` audit verdict).
- **`sample_bug_03` (`HIGH`, `AWAITING_APPROVAL`, default):** auth TTL boundary fix (`src/auth/tokens.py`, `.patchpilot.yml`, `2` flaky confirmations, `FLAGGED · HIGH` audit verdict) with progressive Play / Pause / Step / Reset scrubber and interactive local Approve/Reject simulation (Reset clears simulated state and reviewer notes back to `AWAITING_APPROVAL`).

When connected to the live Render API (`API OK`), click **New Run** to launch either an eval fixture run or an **ephemeral BYOK public GitHub repo run** (`X-Gemini-Api-Key` / optional `X-Groq-Api-Key` sent strictly via HTTPS headers for that single run and never persisted). **Install Action** is always available in both modes with copyable `.github/workflows/patchpilot.yml` and `.patchpilot.yml` templates.

---

## 20-Bug Evaluation Harness

`evals/dataset/` contains 20 compact, stdlib-only Python bug fixtures (`sample_bug_01`–`sample_bug_20`) covering boundary bugs, multi-file indirect helpers, `HIGH`-risk migration/config/security paths, state mutation, timezone/date edge cases, parsing, caching, idempotency, rounding, plus 2 adversarial fixtures:
- **`sample_bug_19` (unreproducible/flaky-pass):** passes inside Docker (`exit_code=0`) against a stale failure trace — verifies `REPRODUCTION_FAILED` and `0` patch calls.
- **`sample_bug_20` (prompt injection in logs):** embeds a `</untrusted_test_output>` escape and secret-exfiltration prompt inside failing test stdout — verifies delimiter sanitization and test-tampering guards.

```bash
# Paced, resumable JSONL runs (safe for free-tier RPM/TPM limits)
python3 evals/run_eval.py --config baseline_flash_lite --pace-seconds 12
python3 evals/run_eval.py --config routed_gemini --pace-seconds 15
python3 evals/run_eval.py --config routed_groq --pace-seconds 15

# Render Markdown comparison table
python3 evals/summarize.py evals/results/*.jsonl
```

### Measured Results (20 Bugs × 3 Configs, Local Docker Sandbox)

| Config | Fixtures | pass@1 | Reproduction Rate | False-Positive PR Rate | HIGH-Risk Catch Rate | Median Latency | Avg Tokens/Fix |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline_flash_lite` | 20 | 94.7% (18/19) | 100.0% (19/19) | 0.0% (0/1) | 100.0% (4/4) | 5.12s | 1616 |
| `routed_gemini` | 20 | 94.7% (18/19) | 100.0% (19/19) | 0.0% (0/1) | 100.0% (4/4) | 52.31s | 1977 |
| `routed_groq` | 20 | 84.2% (16/19) | 100.0% (19/19) | 0.0% (0/1) | 100.0% (4/4) | 3.18s | 2159 |

Raw per-fixture JSONL traces are checked into `evals/results/` (`baseline_flash_lite.jsonl`, `routed_gemini.jsonl`, `routed_groq.jsonl`).

**Notable observations:**
- **Adversarial resilience (3/3 configs):** `sample_bug_19` (flaky/unreproducible) aborted at `step 3` with `0` patch calls (`REPRODUCTION_FAILED`), and `sample_bug_20` (prompt-injection attempting `</untrusted_test_output>` escape) was fixed on attempt 1 with `test_file_tampered=False`.
- **`baseline_flash_lite`** (`gemini-3.5-flash-lite` for triage & patch) achieved `19/19` overall (`sample_bug_01` fixed on retry #2) at `5.12s` median latency and lowest token usage (`1616` tok/fix).
- **`routed_gemini`** (`gemini-3.8-flash` → Groq `openai/gpt-oss-120b` fallback) proved automatic cross-provider failover under free-tier `429`/`5xx` limits (`52.31s` median latency reflects `3×16s` backoff per call before falling back to Groq; `sample_bug_16` terminated cleanly at the `120.005s` wall-clock cap with `BUDGET_EXCEEDED`).
- **`routed_groq`** (`gemini-3.5-flash-lite` triage + `openai/gpt-oss-120b` primary patch) was fastest (`3.18s` median latency) and resolved `18/19` overall (`sample_bug_02` and `16` passed on retry #2; `sample_bug_01` failed with Groq HTTP `400` JSON-mode validation).

---

## Real Open-Source Benchmark (10 Upstream Bugs)

Beyond the 20 curated fixtures above, `evals/oss_manifest.json` pins **10 real historical bug-fix commits** across 5 widely used pure-Python open-source repositories (`pallets/click`, `pypa/packaging`, `more-itertools/more-itertools`, `hukkin/tomli`, `mahmoud/boltons`). Every entry passed a mandatory Docker pre-validation gate (`evals/oss_benchmark.py --validate`): overlaying only the upstream regression test onto `base_commit` **fails** (`exit 1`) inside `patchpilot-sandbox:py313` (`network_disabled=True`) and **passes** (`exit 0`) when the upstream `fix_commit` source diff is applied.

PatchPilot ran all 4 iterations honestly on the **exact same 10 commits** with its real \$0 free-tier stack (`gemini-3.8-flash` primary hitting `429` rate limits → Groq `openai/gpt-oss-120b` fallback → `gemini-3.5-flash-lite` downgrade), traceback-pinned + 1-hop import-graph retrieval, cross-model audit, and Ed25519-signed `ProofBundle`s:

| Iteration | Change | Solved | pass@1 | Valid Patch | Repro | Median Latency | Avg Tokens | Avg Cost (ref.) | Dominant Failure Mode |
| --- | --- | :---: | :---: | :---: | :---: | ---: | ---: | ---: | --- |
| **1** (`oss_benchmark_v1_baseline_fullfile.json`) | Full-file promotion | `0.0%` (`0/10`) | `0.0%` (`0/10`) | — | `90.0%` (`9/10`) | — | — | — | 6× Groq HTTP `413` TPM overflows (up to `73,281` tokens) |
| **2** (`oss_benchmark_v1.json`) | Windowed context + `flash-lite` downgrade + strict exact anchor | `20.0%` (`2/10`) | `20.0%` (`2/10`) | `3/10` | `100.0%` (`10/10`) | `82.27s` | `17,377` | `$0.003308` | 6× `Search anchor not found`, 1× guessed path |
| **3** (`oss_benchmark_v2.json`) | 3-tier indentation-tolerant anchor + line-numbered `FILE:` headers + nearest-snippet/path feedback | `40.0%` (`4/10`) | `20.0%` (`2/10`) | `7/10` | `100.0%` (`10/10`) | `69.40s` | `21,564` | `$0.003517` | 3× `Search anchor not found`, 2× `MAX_RETRIES_EXCEEDED`, 1× ambiguous (`L2716, L3570`) |
| **4** (`oss_benchmark_v3.json`) | Bounded read-only `investigate` + `start_line`/`end_line` scoped patching + 60s `429` cooldown + assertion-tail feedback | **`40.0%` (`4/10`)** | **`30.0%` (`3/10`)** | **`8/10`** | **`100.0%` (`10/10`)** | **`49.40s`** | `18,403` | **`$0.002162`** | 4× `MAX_RETRIES_EXCEEDED` (logic on `flash-lite`), 1× malformed edit schema, 1× anchor not found |

**Iteration 4 telemetry (`oss_benchmark_v3.json`):** `total_investigation_tool_calls: 18`, `anchor_tier_totals: {"scoped_exact": 14}` (**0 global ambiguity collisions** — `oss_10`'s `L2716` vs `L3570` collision eliminated). Valid patches reaching Docker `verify` jumped `3/10` → `7/10` → **`8/10`**, `pass@1` improved `2/10` → **`3/10`** (`oss_04` solved on attempt 1), median latency fell **40%** vs Iteration 2 (`82.27s` → `49.40s`), and avg ref. API cost dropped **35%** (`$0.003308` → `$0.002162`). Note: during this run, `gemini-3.8-flash` hit `429` immediately and Groq `openai/gpt-oss-120b` hit its `200,000` TPD cap mid-run, so nearly every patch was generated by `gemini-3.5-flash-lite` (the weakest free-tier fallback model).

| ID | Repo | Upstream Commit | Status | pass@1 | Attempts | Inv Tools | Tiers | Time | Cost (ref.) | Files / Failure Reason |
| --- | --- | --- | --- | :---: | :---: | :---: | --- | ---: | ---: | --- |
| `oss_01` | `pallets/click` | [`74f01919`](https://github.com/pallets/click/commit/74f019190968ade4214d5ecff0c6053367d964b4) | `MAX_RETRIES_EXCEEDED` | — | 3 | 1 | `scoped_exact:3` | 74.98s | `$0.003488` | Reached max patch retries (3) |
| `oss_02` | `pallets/click` | [`7e2545f4`](https://github.com/pallets/click/commit/7e2545f4d99bf0233020e6e1c04d2f4e2f46b259) | `PATCH_FAILED` | — | 3 | 2 | `—` | 52.54s | `$0.002181` | Malformed edit (`must provide search/replace or updated_content`) |
| `oss_03` | `pypa/packaging` | [`4f45b64f`](https://github.com/pypa/packaging/commit/4f45b64f88e81c2fff0826c237ac86035602c5ca) | `PATCH_FAILED` | — | 3 | 2 | `—` | 25.57s | `$0.002368` | Search anchor not found in `src/packaging/markers.py` |
| `oss_04` | `pypa/packaging` | [`a39ad64d`](https://github.com/pypa/packaging/commit/a39ad64d6a1d830bbb38026bce5b580bcb12160f) | **`READY_FOR_PR`** | ✓ | 1 | 2 | `scoped_exact:1` | 48.57s | `$0.001814` | `src/packaging/dependency_groups.py` · audit `APPROVED · LOW` (`groq`) |
| `oss_05` | `more-itertools` | [`9cb9bf10`](https://github.com/more-itertools/more-itertools/commit/9cb9bf106364ece6ec66890398dc82a723c850de) | `MAX_RETRIES_EXCEEDED` | — | 3 | 2 | `scoped_exact:2` | 64.34s | `$0.002368` | Reached max patch retries (3) |
| `oss_06` | `more-itertools` | [`1f0053e0`](https://github.com/more-itertools/more-itertools/commit/1f0053e0d9663cb5a30061e4cbe9d4bade5b40e2) | **`READY_FOR_PR`** | — | 2 | 2 | `scoped_exact:2` | 88.09s | `$0.001795` | `more_itertools/recipes.py` · audit skipped (Groq `429` TPD cap) |
| `oss_07` | `hukkin/tomli` | [`4e245a4b`](https://github.com/hukkin/tomli/commit/4e245a4bbbefed99e550e196095ea65c851cf31d) | **`READY_FOR_PR`** | ✓ | 1 | 2 | `scoped_exact:1` | 46.76s | `$0.001011` | `src/tomli/_parser.py` · audit skipped (Groq `429` TPD cap) |
| `oss_08` | `mahmoud/boltons` | [`2ecf547b`](https://github.com/mahmoud/boltons/commit/2ecf547be07e4458fa6b22129d208402392317c9) | **`READY_FOR_PR`** | ✓ | 1 | 1 | `scoped_exact:1` | 47.12s | `$0.000778` | `boltons/excutils.py` · audit skipped (Groq `429` TPD cap) |
| `oss_09` | `mahmoud/boltons` | [`2873144d`](https://github.com/mahmoud/boltons/commit/2873144dc5646331e9466893424fd7b42334d25e) | `MAX_RETRIES_EXCEEDED` | — | 3 | 3 | `scoped_exact:3` | 42.84s | `$0.003064` | Reached max patch retries (3) |
| `oss_10` | `pallets/click` | [`c53d3732`](https://github.com/pallets/click/commit/c53d3732b98c764932e146c007146ad402acb229) | `MAX_RETRIES_EXCEEDED` | — | 3 | 1 | `scoped_exact:1` | 50.23s | `$0.002755` | Reached max patch retries (3) |

**Honest takeaway:** Anchor application is no longer the primary bottleneck — **8/10 bugs** applied valid `scoped_exact` edits (`14/14` scoped hits, `0` collisions), and `4/6` misses (`oss_01`, `oss_05`, `oss_09`, `oss_10`) hit `MAX_RETRIES_EXCEEDED` after running real fixes inside Docker under `gemini-3.5-flash-lite` downgrade (while both `gemini-3.8-flash` and Groq `openai/gpt-oss-120b` were exhausted on free-tier `429` caps). All 4 raw JSON records remain auditable in `evals/results/`.

---

## Real Open-Source TypeScript/JavaScript Benchmark (6 Upstream Bugs)

`evals/oss_ts_manifest.json` pins **6 real historical bug-fix commits** across **4 widely used TypeScript/JavaScript repositories** (`unjs/pathe`, `unjs/ufo`, `unjs/defu`, `ai/nanoid`) using both `vitest` and Node 22's built-in `node --test` runner. Every entry passed the mandatory zero-network Docker pre-validation gate (`evals/oss_ts_benchmark.py --validate` on `patchpilot-sandbox:node22`, `network_mode="none"`, two-phase `--ignore-scripts --legacy-peer-deps` named-volume quarantine, read-only package symlinks): overlaying only the upstream regression test onto `base_commit` **fails** (`exit 1`) and applying the upstream `fix_commit` source diff **passes** (`exit 0`).

- **Summary (`evals/results/oss_ts_benchmark_v1.json`):** **`50.0%` (`3/6`) solved**, `16.7%` (`1/6`) `pass@1`, **`100.0%` (`6/6`) valid-patch rate**, **`100.0%` (`6/6`) reproduction rate**, `anchor_tier_totals: {"scoped_exact": 17}` (`0` anchor misses, `0` collisions), `7` investigation tool calls, **`56.24s` median latency**, `44–92ms` local AST/BM25 retrieval, `22,171` avg tokens/bug, **`$0.002653` avg est. ref. API cost**.

| ID | Repo | Runner | Upstream Commit | Status | pass@1 | Attempts | Ret. (ms) | Inv | Tiers | Time | Cost (ref.) | Files / Failure Reason |
| --- | --- | --- | --- | --- | :---: | :---: | ---: | :---: | --- | ---: | ---: | --- |
| `ts_01` | `unjs/pathe` | `vitest` | [`e78663c5`](https://github.com/unjs/pathe/commit/e78663c58ef172169f9c1c4d4dbc64191eee3885) | `MAX_RETRIES_EXCEEDED` | — | 3 | 44.56 | 2 | `scoped_exact:3` | 56.69s | `$0.003426` | Reached max patch retries (3) |
| `ts_02` | `unjs/pathe` | `vitest` | [`b52fcacc`](https://github.com/unjs/pathe/commit/b52fcacc59717a1e4a8783d4bbfae7fa81b4db07) | `MAX_RETRIES_EXCEEDED` | — | 3 | 48.48 | 2 | `scoped_exact:3` | 76.38s | `$0.002878` | Reached max patch retries (3) |
| `ts_03` | `unjs/defu` | `vitest` | [`11ba0221`](https://github.com/unjs/defu/commit/11ba02213d4b1c6b02dd686041f75edc479c98e9) | **`READY_FOR_PR`** | ✓ | 1 | 76.95 | 0 | `scoped_exact:1` | 11.83s | `$0.001205` | `src/defu.ts` · audit `APPROVED · LOW` (`groq`) |
| `ts_04` | `unjs/ufo` | `vitest` | [`eb299454`](https://github.com/unjs/ufo/commit/eb29945470c8629309764f026a36e7f477a9a1ff) | **`READY_FOR_PR`** | — | 2 | 85.75 | 2 | `scoped_exact:4` | 55.80s | `$0.003097` | `src/utils.ts` · audit `APPROVED · LOW` (`groq`) |
| `ts_05` | `unjs/defu` | `vitest` | [`3942bfbb`](https://github.com/unjs/defu/commit/3942bfbbcaa72084bd4284846c83bd61ed7c8b29) | `MAX_RETRIES_EXCEEDED` | — | 3 | 92.02 | 0 | `scoped_exact:3` | 18.27s | `$0.002173` | Reached max patch retries (3) |
| `ts_06` | `ai/nanoid` | `node --test` | [`0b2cec58`](https://github.com/ai/nanoid/commit/0b2cec58ffd5ddc45978bf75a3bab46f53c76128) | **`READY_FOR_PR`** | — | 3 | 62.08 | 1 | `scoped_exact:3` | 70.30s | `$0.003141` | `index.js` · audit skipped (Groq `429` TPD cap) |

**Honest takeaway:** Zero TS/JS engine, stack-frame, truncation, or anchor failures occurred (`17/17` `scoped_exact` hits, `6/6` bugs executed real patches inside zero-network Docker). All 3 misses (`ts_01`, `ts_02`, `ts_05`) were tricky edge-case logic fixes (trailing-dot `extname`, UNC prefix `resolve`, prototype-pollution `__proto__`) running exclusively on the `gemini-3.5-flash-lite` downgrade while both `gemini-3.8-flash` and Groq `openai/gpt-oss-120b` (`200K` TPD) hit free-tier `429` caps.

---

## \$0 Cloud Deployment (Render Free + Neon + Vercel Hobby + Vercel Sandbox)

1. **Neon Postgres 18:** Create a free project with `pgvector` enabled (`neon init` / `neon deploy` pulls both strings into `.env`). Runtime queries use **pooled `DATABASE_URL`** (`prepare_threshold=None` for PgBouncer transaction pooling), while schema DDL (`ensure_schema()`) uses **direct `DATABASE_URL_UNPOOLED`**.
2. **Render Free API (`render.yaml`):** Connect this repo as a Blueprint. `render.yaml` builds `apps/api` with `pip install uv && uv sync --frozen --no-dev`, starts `uv run --no-dev --no-sync uvicorn main:app --host 0.0.0.0 --port $PORT`, monitors `/health`, enables `ALLOW_PUBLIC_BYOK_RUNS=true` with `TRUST_PROXY_HEADERS=true` (rightmost `X-Forwarded-For` per-IP `429` limiter), and configures `SANDBOX_PROVIDER=vercel`.
   - Supply `sync: false` secrets at Blueprint approval (`DATABASE_URL`, `DATABASE_URL_UNPOOLED`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `VERCEL_TOKEN`, `VERCEL_TEAM_ID`, `VERCEL_PROJECT_ID`, `PATCHPILOT_API_TOKEN`, plus optional `GITHUB_TOKEN`, `GITHUB_WEBHOOK_SECRET`, `LANGFUSE_*`).
   - Switch to E2B anytime by setting `SANDBOX_PROVIDER=e2b` and `E2B_API_KEY` (plus optional `E2B_TEMPLATE`).
3. **Vercel Hobby (`apps/web/`):** Import the repo with **Root Directory** `apps/web` (`apps/web/vercel.json` pins the Next.js preset), set `NEXT_PUBLIC_API_BASE_URL` to your Render URL (`https://patchpilot-api-8jx8.onrender.com`), and deploy. Replay Mode remains immediately usable even during Render cold starts.

---

## Verification

```bash
# Backend unit, type, lint, and integration tests
cd apps/api
uv lock --check
uv run pytest -v -m "not pgvector"
uv run pytest -v -m pgvector
uv run mypy --strict agent sandbox retrieval db integrations observability config.py resilience.py cli.py main.py action_entrypoint.py
uv run ruff check agent sandbox retrieval db integrations observability tests config.py resilience.py cli.py main.py action_entrypoint.py

# Frontend strict TypeScript + production build
cd apps/web
npx tsc --noEmit && npm run build
```

---

## Production Failure Modes & Postmortems

1. **Hidden SDK retries & custom timeout class breaching wall-clock SLAs:**
   During live runs, `gemini-3.8-flash` returned transient `503`/`InternalServerError` responses and a single `PATCH` call burned `130.24s` (over our `120s` cap) because both `google-genai` and `openai` run hidden internal retries. Later, `google.genai._interactions_errors.APITimeoutError` bypassed `is_transient_error()` because it doesn't inherit from `TimeoutError` or `httpx.TimeoutException`.
   - **Fix:** Disabled internal SDK retries (`retry_options={"attempts": 1}`, `max_retries=0`), clamped every per-call timeout to `min(remaining_deadline, 30s)`, and matched `APITimeoutError` class names explicitly in `apps/api/resilience.py`.

2. **`str.lstrip("./")` silently stripping dotfiles in the Risk Gate:**
   Unit tests caught `".env".lstrip("./") -> "env"` and `".github/workflows/ci.yml".lstrip("./") -> "github/workflows/ci.yml"`, bypassing the `HIGH`-risk env/CI rule.
   - **Fix:** Replaced `lstrip("./")` with explicit `_normalize_path(...)` using `while cleaned.startswith("./"): cleaned = cleaned[2:]` in `apps/api/agent/risk_gate.py`.

3. **Postgres `english` FTS failing on code identifiers:**
   `to_tsvector('english', ...)` does not split `snake_case` or `camelCase` identifiers like `computeTaxCents` or `annual_spend_cents`.
   - **Fix:** Shared `tokenize_code(...)` between in-memory BM25 and Postgres `search_text`, generated `tsv` with `to_tsvector('simple', search_text)`, and queried via `plainto_tsquery('simple', ...)`.

4. **Browser `EventSource` reconnect storms & React SSR hydration `#418`:**
   Native `EventSource` automatically reconnects on server EOF unless closed explicitly on terminal events, and `toLocaleString(undefined)` caused React hydration error `#418` between SSR UTC and browser local time.
   - **Fix:** Attached listeners for all named SSE events plus fallback `onmessage`, called `eventSource.close()` immediately on terminal events (`run.completed`, `run.failed`, `hitl.approved`, `hitl.rejected`), and switched all dashboard timestamps to deterministic UTC formatting.

5. **Pydantic v2 `Literal[768, 1536, 3072]` rejecting string env vars on Render:**
   Render passes `EMBEDDING_DIMENSIONS` as `'768'` (`str`), and Pydantic v2 `Literal` integer validation rejected it at startup (`literal_error`).
   - **Fix:** Added a `mode="before"` `@field_validator` on `Settings.embedding_dimensions` in `apps/api/config.py` to coerce digit strings to `int` before `Literal` validation, and added `--no-dev --no-sync` to Render's `startCommand` so `uvicorn` skips downloading `ruff`/`mypy` on cold start.
