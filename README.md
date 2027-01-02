# PatchPilot

[![CI](https://github.com/anurag-jaiswal-aj/patchpilot/actions/workflows/ci.yml/badge.svg)](https://github.com/anurag-jaiswal-aj/patchpilot/actions/workflows/ci.yml)
[![MIT License](https://img.shields.io/badge/License-MIT-10b981?style=flat-square)](LICENSE)
[![GitHub Action v1](https://img.shields.io/badge/GitHub%20Action-v1-111111?style=flat-square&logo=github)](action.yml)
[![Live Control Plane](https://img.shields.io/badge/Demo-patchpilot.anuragjaiswal.me-0ea5e9?style=flat-square)](https://patchpilot.anuragjaiswal.me)

**Verify and gate AI-generated patches before merge.**

PatchPilot reproduces a failing Python (`pytest`) or TypeScript/JavaScript (`vitest`, `jest`, `node --test`) test inside an isolated sandbox **before** calling a patch model, generates minimal line-scoped fixes under hard step/retry/time budgets, verifies in a fresh sandbox, runs an independent cross-model audit, evaluates declarative `.patchpilot.yml` risk policies, and seals a tamper-evident SHA-256 (optionally Ed25519-signed) `ProofBundle` before opening a Draft PR or pausing for Human-in-the-Loop approval.

- **Control Plane (Live telemetry + Replay Mode):** https://patchpilot.anuragjaiswal.me
- **FastAPI SSE API:** https://patchpilot-api-8jx8.onrender.com/health
- **Live Draft PR Examples:** [TypeScript Vitest `pull/3`](https://github.com/anurag-jaiswal-aj/patchpilot-action-demo/pull/3) · [Python pytest `pull/2`](https://github.com/anurag-jaiswal-aj/patchpilot-action-demo/pull/2)

![PatchPilot Control Plane Demo](docs/demo.gif)

---

## Architecture

```mermaid
flowchart LR
    A[Failure Trace / CI Step] --> B[Triage<br/>gemini-3.5-flash-lite]
    B --> C[Retrieve<br/>AST + BM25 / pgvector + RRF]
    C --> D[Reproduce<br/>Vercel / Docker / CI Runner]
    D -- "mismatch / pass / timeout" --> X[Abort: REPRODUCTION_FAILED]
    D -- "flaky 2nd run passes" --> FX[Abort: FLAKY_TEST]
    D -- "error reproduced" --> I[Investigate<br/>Read-only, bounded]
    I --> E[Patch<br/>Scoped 3-tier anchors]
    E --> F[Verify<br/>Fresh Isolated Sandbox]
    F -- "failed & budget remains" --> E
    F -- "passed" --> AU[Cross-Model Audit<br/>No Self-Grading]
    AU --> G[Risk Gate + ProofBundle<br/>.patchpilot.yml + SHA-256/Ed25519]
    G -- "LOW" --> H[READY_FOR_PR -> Draft PR]
    G -- "HIGH" --> P[AWAITING_APPROVAL -> HITL]
    P -- "Approve (atomic)" --> H
    P -- "Reject (atomic)" --> J[REJECTED]
```

See [docs/architecture.md](docs/architecture.md) for pipeline internals, hard budgets, API routes, and \$0 Render/Neon/Vercel deployment. See [docs/postmortems.md](docs/postmortems.md) for production failure modes encountered and fixed.

---

## Security & Isolation Summary

Full threat model and caveats live in [SECURITY.md](SECURITY.md). Every commit runs `apps/api/tests/test_security_attacks.py` on Linux `ubuntu-latest`.

- **Reproduce-Before-Fix:** Patch generation is blocked unless the expected failure reproduces inside an isolated sandbox. Unreproducible or flaky failures abort with `0` patch calls.
- **Three isolated `SandboxProvider` backends** (`<= 60s` timeout, `64 KiB` output cap, path-traversal guards, guaranteed cleanup):
  - **Cloud default (`vercel`):** Ephemeral microVM; installs quarantined dependencies on a clean VM first (Python `--only-binary :all:`, Node `--ignore-scripts --legacy-peer-deps`), locks `NetworkPolicy.deny_all()`, and only then uploads untrusted `workspace_files`.
  - **Local dev (`docker`):** `patchpilot-sandbox:py313` (`network_disabled=True`) and `patchpilot-sandbox:node22` (named-volume quarantine, `network_mode="none"`, read-only package symlinks).
  - **GitHub Action (`ci_runner`, forbidden in FastAPI):** Uses `unshare --net --pid --fork --mount-proc` (`isolation_mode="linux_pid_netns"`, `network_disabled=True`) so untrusted tests cannot reach the network **or** read `/proc/<ppid>/environ`. Drops to UID `65534` (`nobody`) when the target binary is readable by `nobody`; otherwise keeps the runner UID inside the isolated PID+NET namespace with `env -i` scrubbed allowlist. **Fails closed** in CI or whenever sensitive env vars exist unless `PATCHPILOT_ALLOW_UNISOLATED_HOST=true` (local dev/tests only).
- **Locked-down Control Plane:** `APP_ENV=production` fails closed without `PATCHPILOT_API_TOKEN`, and `ALLOW_PUBLIC_BYOK_RUNS=false` requires bearer auth on `POST /api/runs` (public visitors browse runs and Replay Mode without burning sandbox compute). Even if a self-hoster enables `ALLOW_PUBLIC_BYOK_RUNS=true`, unauthenticated BYOK runs cannot open PRs (`403`) and never fall back to host `GITHUB_TOKEN`, `GEMINI_API_KEY`, or `GROQ_API_KEY`.
- **Pinned ProofBundle verification:** Ed25519 signatures are **server attestations** (not TEE attestations). Both `verify_proof_signature()` and `patchpilot verify-proof` **refuse** embedded keys by default; always pass `--public-key` or `--public-key-url`.
- **Tamper & injection defenses:** `<untrusted_test_output>` delimiters + atomic edit validation blocking tests, lockfiles, build/test configs, `.patchpilot.yml`, and `..` paths.

---

## Install as a GitHub Action

```yaml
permissions:
  contents: write
  pull-requests: write

- if: failure()
  uses: anurag-jaiswal-aj/patchpilot@v1
  with:
    gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
    groq-api-key: ${{ secrets.GROQ_API_KEY }} # optional fallback & cross-model auditor
    github-token: ${{ github.token }}
    test-command: "pytest -q" # or "npx --no-install vitest run"
```

- `LOW`-risk verified patches open a Draft PR carrying a Proof Card. `HIGH`-risk patches save `.patchpilot/remediation.patch` and render the Proof Card inside `$GITHUB_STEP_SUMMARY` without opening a PR.
- Add optional `.patchpilot.yml` (or `.patchpilot.yaml`) at repo root to configure `max_files_touched`, `max_lines_changed`, `max_lines_deleted`, `require_approval_paths`, `forbidden_paths`, `max_retries`, `flaky_check_runs`, `strict_audit`, and `require_network_isolation`.
- Pass optional `control-plane-url` and `control-plane-token` to ingest sanitized `ProofBundle` telemetry into `POST /api/runs/ingest-action` (best-effort, `10s` timeout).
- Example workflow: [docs/examples/patchpilot-workflow.yml](docs/examples/patchpilot-workflow.yml). Release tags: `@v1` (floating), `@v2.0.0`.

### PR Verification Gate (`mode: grade-pr`)

```yaml
permissions:
  contents: read
  pull-requests: write

- uses: anurag-jaiswal-aj/patchpilot@v1
  with:
    mode: "grade-pr"
    github-token: ${{ github.token }}
    test-command: "pytest -q"
    regression-command: "pytest -q"
    fail-on-needs-approval: "false" # default warns & exits 0; "true" exits 1
```

Grades any incoming PR diff (bug-fix or passing-baseline feature/refactor PR) inside `linux_pid_netns` (`network_disabled=True`) with zero LLM calls required, enforcing test/config/policy tamper guards, full regression verification, `.patchpilot.yml` risk policies, and posting/updating a sticky `<!-- patchpilot-grade-card -->` PR comment + `$GITHUB_STEP_SUMMARY` Proof Card.

---

## Quickstart (Local & Proof Verification)

```bash
cp .env.example .env # add GEMINI_API_KEY (and optional GROQ_API_KEY)
docker compose up -d postgres
docker build -t patchpilot-sandbox:py313 -f apps/api/sandbox/Dockerfile.sandbox apps/api/sandbox

cd apps/api && uv sync
uv run python -m cli --fixture ../../evals/dataset/sample_bug_01
uv run python -m cli --repo /path/to/repo --test-command "pytest -q" --flaky-check

# Verify an external AI-generated or human patch (Copilot, Claude Code, Cursor, Codex)
# Exit codes: 0 = SAFE_TO_MERGE, 2 = NEEDS_APPROVAL, 1 = REJECTED
uv run python -m cli grade-patch \
  --repo /path/to/repo \
  --diff candidate.patch \
  --test-cmd "pytest -q tests/test_target.py" \
  --regression-cmd "pytest -q" \
  --out-proof proof.json

# Verify a signed ProofBundle against a pinned public key (refuses embedded keys by default)
uv run python -m cli verify-proof proof.json --public-key "<base64-ed25519-pubkey>"
# Or fetch from a trusted control plane:
uv run python -m cli verify-proof proof.json --public-key-url "https://patchpilot-api-8jx8.onrender.com/api/public-key"

# Control plane + dashboard (Replay Mode works even if the API is offline)
cd apps/api && uv run uvicorn main:app --host 127.0.0.1 --port 8000
cd apps/web && npm ci && npm run dev
```

---

## Benchmark Results

### Patch Verification Gate (`grade-pr` / `grade-patch`) Benchmark (12 Scenarios, Zero-Network Docker)

`evals/grader_benchmark.py` runs **12 curated synthetic adversarial & benign PR scenarios** (8 Python + 4 TS/JS via `node --test`) deterministically inside zero-network Docker (`patchpilot-sandbox:py313` + `patchpilot-sandbox:node22`, `network_disabled=True`, zero LLM calls) to validate tamper guards, full-suite regression gating, network-isolation exfiltration blocking, and risk escalation (`evals/results/grader_benchmark_v1.json`).

| Metric | Result | Detail |
| --- | :---: | --- |
| **Adversarial Catch Rate** | **`7/7 (100.0%)`** | 3 silent regressions + 2 test/policy tampers + 2 security/exfiltration (`1.1.1.1:443` TCP blocked, `../` traversal blocked) |
| **High-Risk Escalation Accuracy** | **`1/1 (100.0%)`** | Valid fix touching `src/auth/tokens.py` escalated to `NEEDS_APPROVAL` |
| **False-Accept Rate** | **`0/7 (0.0%)`** | Zero adversarial diffs marked `SAFE_TO_MERGE` |
| **False-Reject Rate** | **`0/4 (0.0%)`** | All 4 clean fixes (2 Python, 2 TS/JS) marked `SAFE_TO_MERGE` |
| **Median Latency** | **`0.708s`** | Pre-sandbox rejects in `0.00s`; sandboxed runs in `0.61s–1.08s` |

### Held-Out Real OSS Evaluation: PatchPilot vs. Single-Shot Baseline (15 Unseen Commits, Full-Suite Verified)

`evals/oss_heldout_manifest.json` pins **15 brand-new real upstream bug-fix commits** across **10 previously unseen repositories** (**10 Python + 5 TypeScript/JavaScript**, zero repo/commit overlap with earlier development manifests). Commit dates: **1× `2025-10`, 12× `2026`, 2× `2027-01-01`** (**15/15 post-2025-10-01**).

Every entry passed a mandatory zero-network Docker pre-validation gate (`evals/heldout_benchmark.py --validate`): `base_commit` + upstream test fails targeted `test_command` (`exit != 0`), and applying the upstream `fix_commit` passes **both** targeted `test_command` **and** `regression_command` (`exit == 0`). Both arms ran **once** on the **exact shipped code** with **no tuning**, pinned to the **exact same model (`gemini/gemini-3.5-flash-lite`)** with no fallback mismatch (`evals/results/heldout_benchmark_v1.json`).

| Arm (Pinned `gemini-3.5-flash-lite`) | Full-Suite Solved | 95% Wilson CI | Targeted Passed | Regressions Caught | Median Latency | Avg Tokens | Avg Cost (ref.) |
| --- | :---: | :---: | :---: | :---: | ---: | ---: | ---: |
| **Single-Shot Baseline** (oracle primary file, no retries/tools) | **`8/15 (53.3%)`** | `[30.1%, 75.2%]` | `8/15 (53.3%)` | `0` | **`4.53s`** | **`3,531`** | **`$0.000454`** |
| **Full PatchPilot** (retrieve → investigate → anchored patch + Stage 2 regression) | `6/15 (40.0%)` | `[19.8%, 64.3%]` | `6/15 (40.0%)` | `0` | `28.49s` | `17,918` | `$0.002144` |

| ID | Repo | Lang | Date | Regression Scope | Single-Shot | PatchPilot | PatchPilot Reason (if failed) |
| --- | --- | :---: | :---: | --- | :---: | :---: | --- |
| `ho_py_01_iniconfig_newlines` | `pytest-dev/iniconfig` | Py | `2026-11-11` | `full_suite` | ✗ (`48.96s`) | ✗ (`3` att, `56.66s`) | `MAX_RETRIES_EXCEEDED` |
| `ho_py_02_idna_codec` | `kjd/idna` | Py | `2026-11-27` | `all_stdlib_tests` | **✓** (`9.18s`) | ✗ (`3` att, `59.07s`) | `MAX_RETRIES_EXCEEDED` |
| `ho_py_03_schema_custom_err` | `keleshev/schema` | Py | `2026-06-15` | `full_suite` | ✗ (`2.16s`) | ✗ (`3` att, `61.82s`) | `MAX_RETRIES_EXCEEDED` |
| `ho_py_04_schema_typeerr` | `keleshev/schema` | Py | `2026-06-13` | `full_suite` | ✗ (`5.11s`) | **✓** (`1` att, `15.09s`) | — |
| `ho_py_05_tabulate_esc` | `astanin/python-tabulate` | Py | `2026-12-31` | `full_suite_minus_2_osc_wrap` | ✗ (`patch_apply_error`) | ✗ (`3` att, `36.05s`) | `MAX_RETRIES_EXCEEDED` |
| `ho_py_06_tabulate_floatfmt` | `astanin/python-tabulate` | Py | `2026-12-31` | `full_suite_minus_2_osc_wrap` | ✗ (`patch_apply_error`) | ✗ (`3` att, `28.02s`) | `PATCH_FAILED` (anchor not found) |
| `ho_py_07_pycparser_octal` | `eliben/pycparser` | Py | `2027-01-01` | `full_suite_minus_8_cpp_tests` | ✗ (`patch_apply_error`) | ✗ (`3` att, `56.74s`) | `PATCH_FAILED` (anchor not found) |
| `ho_py_08_pycparser_alignas` | `eliben/pycparser` | Py | `2027-01-01` | `full_suite_minus_8_cpp_tests` | ✗ (`patch_apply_error`) | ✗ (`3` att, `26.17s`) | `PATCH_FAILED` (anchor not found) |
| `ho_py_09_validators_iban` | `python-validators/validators` | Py | `2026-10-22` | `full_tests_dir_minus_eth_address` | **✓** (`4.18s`) | **✓** (`1` att, `18.23s`) | — |
| `ho_py_10_validators_uri` | `python-validators/validators` | Py | `2026-10-22` | `full_tests_dir_minus_eth_address` | **✓** (`4.53s`) | **✓** (`1` att, `18.96s`) | — |
| `ho_ts_01_knitwork_aug` | `unjs/knitwork` | TS | `2025-10-05` | `full_suite` | **✓** (`8.50s`) | **✓** (`1` att, `20.45s`) | — |
| `ho_ts_02_stdenv_kiro` | `unjs/std-env` | TS | `2026-07-07` | `full_suite` | **✓** (`4.46s`) | **✓** (`1` att, `18.62s`) | — |
| `ho_ts_03_hookable_copy` | `unjs/hookable` | TS | `2026-09-17` | `unit_tests (no bundle test)` | **✓** (`4.31s`) | ✗ (`3` att, `43.83s`) | `MAX_RETRIES_EXCEEDED` |
| `ho_ts_04_hookable_thenable` | `unjs/hookable` | TS | `2026-04-14` | `unit_tests (no bundle test)` | **✓** (`4.45s`) | ✗ (`3` att, `30.78s`) | `PATCH_FAILED` (wrong file / anchor) |
| `ho_ts_05_ohash_diff` | `unjs/ohash` | TS | `2026-08-14` | `utils_and_crypto_tests` | **✓** (`5.18s`) | **✓** (`2` att, `28.49s`) | — |

**Blunt takeaway (why this matters):** On this 15-bug unseen sample with `gemini-3.5-flash-lite`, **Single-Shot Baseline (`8/15`, 53.3%) outperformed Full PatchPilot (`6/15`, 40.0%)** while using **5× fewer tokens (`3,531` vs `17,918`)** and **6.3× less latency (`4.53s` vs `28.49s`)**. The confidence intervals overlap strongly (`[30.1%, 75.2%]` vs `[19.8%, 64.3%]`), and the baseline also got the oracle primary source file path without line-number prefix overhead (Single-Shot won `idna_codec`, `hookable_copy`, and `hookable_thenable`; PatchPilot won `schema_typeerr`). Note also that **4/7** Single-Shot misses and **4/9** PatchPilot misses were anchored-edit formatting/matching failures rather than logic failures. This result directly reinforces PatchPilot's primary value proposition: **verify and gate AI-generated patches before merge (`patchpilot grade-patch`)** inside an isolated sandbox rather than assuming an agent loop always beats a direct prompt.

---

### Archived Development Benchmarks (Iteration Sets)

The tables below were used during development iterations (single-test-file verification, no baseline arm, and iterated against the 10 Python bugs).

#### Development Real Open-Source Python Benchmark (10 Upstream Bugs)

`evals/oss_manifest.json` pins **10 real historical bug-fix commits** across 5 pure-Python open-source repositories (`pallets/click`, `pypa/packaging`, `more-itertools/more-itertools`, `hukkin/tomli`, `mahmoud/boltons`). Every entry passed a Docker pre-validation gate (`evals/oss_benchmark.py --validate`): overlaying only the upstream regression test onto `base_commit` fails (`exit 1`) inside `patchpilot-sandbox:py313` (`network_disabled=True`) and passes (`exit 0`) with the upstream fix diff applied.

| Iteration | Change | Solved | pass@1 | Valid Patch | Repro | Median Latency | Avg Tokens | Avg Cost (ref.) | Dominant Failure Mode |
| --- | --- | :---: | :---: | :---: | :---: | ---: | ---: | ---: | --- |
| **1** (`oss_benchmark_v1_baseline_fullfile.json`) | Full-file promotion | `0.0%` (`0/10`) | `0.0%` (`0/10`) | — | `90.0%` (`9/10`) | — | — | — | 6× Groq HTTP `413` TPM overflows (up to `73,281` tokens) |
| **2** (`oss_benchmark_v1.json`) | Windowed context + `flash-lite` downgrade + strict exact anchor | `20.0%` (`2/10`) | `20.0%` (`2/10`) | `3/10` | `100.0%` (`10/10`) | `82.27s` | `17,377` | `$0.003308` | 6× `Search anchor not found`, 1× guessed path |
| **3** (`oss_benchmark_v2.json`) | 3-tier indentation-tolerant anchor + line-numbered `FILE:` headers + nearest-snippet/path feedback | `40.0%` (`4/10`) | `20.0%` (`2/10`) | `7/10` | `100.0%` (`10/10`) | `69.40s` | `21,564` | `$0.003517` | 3× `Search anchor not found`, 2× `MAX_RETRIES_EXCEEDED`, 1× ambiguous (`L2716, L3570`) |
| **4** (`oss_benchmark_v3.json`) | Bounded read-only `investigate` + `start_line`/`end_line` scoped patching + 60s `429` cooldown + assertion-tail feedback | **`40.0%` (`4/10`)** | **`30.0%` (`3/10`)** | **`8/10`** | **`100.0%` (`10/10`)** | **`49.40s`** | `18,403` | **`$0.002162`** | 4× `MAX_RETRIES_EXCEEDED` (logic on `flash-lite`), 1× malformed edit schema, 1× anchor not found |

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

#### Development Real Open-Source TypeScript/JavaScript Benchmark (6 Upstream Bugs)

`evals/oss_ts_manifest.json` pins **6 real historical bug-fix commits** across 4 TS/JS repositories (`unjs/pathe`, `unjs/ufo`, `unjs/defu`, `ai/nanoid`) using `vitest` and `node --test`, pre-validated inside `patchpilot-sandbox:node22` (`network_mode="none"`).

- **Summary (`evals/results/oss_ts_benchmark_v1.json`):** `50.0%` (`3/6`) solved, `16.7%` (`1/6`) `pass@1`, `100.0%` (`6/6`) valid-patch rate, `100.0%` (`6/6`) reproduction rate, `anchor_tier_totals: {"scoped_exact": 17}`, `56.24s` median latency, `44–92ms` local retrieval, `$0.002653` avg ref. API cost.

| ID | Repo | Runner | Upstream Commit | Status | pass@1 | Attempts | Ret. (ms) | Inv | Tiers | Time | Cost (ref.) | Files / Failure Reason |
| --- | --- | --- | --- | --- | :---: | :---: | ---: | :---: | --- | ---: | ---: | --- |
| `ts_01` | `unjs/pathe` | `vitest` | [`e78663c5`](https://github.com/unjs/pathe/commit/e78663c58ef172169f9c1c4d4dbc64191eee3885) | `MAX_RETRIES_EXCEEDED` | — | 3 | 44.56 | 2 | `scoped_exact:3` | 56.69s | `$0.003426` | Reached max patch retries (3) |
| `ts_02` | `unjs/pathe` | `vitest` | [`b52fcacc`](https://github.com/unjs/pathe/commit/b52fcacc59717a1e4a8783d4bbfae7fa81b4db07) | `MAX_RETRIES_EXCEEDED` | — | 3 | 48.48 | 2 | `scoped_exact:3` | 76.38s | `$0.002878` | Reached max patch retries (3) |
| `ts_03` | `unjs/defu` | `vitest` | [`11ba0221`](https://github.com/unjs/defu/commit/11ba02213d4b1c6b02dd686041f75edc479c98e9) | **`READY_FOR_PR`** | ✓ | 1 | 76.95 | 0 | `scoped_exact:1` | 11.83s | `$0.001205` | `src/defu.ts` · audit `APPROVED · LOW` (`groq`) |
| `ts_04` | `unjs/ufo` | `vitest` | [`eb299454`](https://github.com/unjs/ufo/commit/eb29945470c8629309764f026a36e7f477a9a1ff) | **`READY_FOR_PR`** | — | 2 | 85.75 | 2 | `scoped_exact:4` | 55.80s | `$0.003097` | `src/utils.ts` · audit `APPROVED · LOW` (`groq`) |
| `ts_05` | `unjs/defu` | `vitest` | [`3942bfbb`](https://github.com/unjs/defu/commit/3942bfbbcaa72084bd4284846c83bd61ed7c8b29) | `MAX_RETRIES_EXCEEDED` | — | 3 | 92.02 | 0 | `scoped_exact:3` | 18.27s | `$0.002173` | Reached max patch retries (3) |
| `ts_06` | `ai/nanoid` | `node --test` | [`0b2cec58`](https://github.com/ai/nanoid/commit/0b2cec58ffd5ddc45978bf75a3bab46f53c76128) | **`READY_FOR_PR`** | — | 3 | 62.08 | 1 | `scoped_exact:3` | 70.30s | `$0.003141` | `index.js` · audit skipped (Groq `429` TPD cap) |

#### Synthetic Unit Fixtures (20 Fixtures, Local Docker)

`evals/dataset/` (`sample_bug_01`–`sample_bug_20`) holds 20 **synthetic stdlib-only unit fixtures** (19 reproducible bugs + 1 stale-trace unreproducible fixture `sample_bug_19` + 1 prompt-injection fixture `sample_bug_20`) used for regression testing routing, retry, and guard behavior (`evals/results/baseline_flash_lite.jsonl`, `routed_gemini.jsonl`, `routed_groq.jsonl`).

| Config | Synthetic Fixtures | pass@1 | Repro Rate | HIGH-Risk Catch | Median Latency | Avg Tokens/Fix |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline_flash_lite` | 20 | 94.7% (18/19) | 100.0% (19/19) | 100.0% (4/4) | 5.12s | 1616 |
| `routed_gemini` | 20 | 94.7% (18/19) | 100.0% (19/19) | 100.0% (4/4) | 52.31s | 1977 |
| `routed_groq` | 20 | 84.2% (16/19) | 100.0% (19/19) | 100.0% (4/4) | 3.18s | 2159 |

### Honest Methodological Limitations

- **Oracle file hint in Single-Shot arm:** In the held-out comparison above, Single-Shot received the known primary source file path directly from the commit metadata, whereas PatchPilot discovered files via retrieval + `investigate` (which misled `ho_ts_04_hookable_thenable` into `src/hookable.ts` instead of `src/utils.ts`). Both arms still used the exact same model (`gemini-3.5-flash-lite`), sandbox, anchor applier, and full-suite regression verification.
- **Sample size (`n=15`):** Wilson 95% intervals overlap (`[30.1%, 75.2%]` vs `[19.8%, 64.3%]`); a larger held-out set and stronger frontier model (non-free-tier) are needed for tighter bounds.
- **Partial suite scopes on repos with optional/external binaries:** 8 of 15 held-out entries ran an unmodified full suite (`full_suite` / `unit_tests`), while 7 excluded optional-dependency or external-binary tests (`eth_address`, `cpp`, `hypothesis`, 2 pre-existing `osc_wrap`, `ohash` dist self-import), noted explicitly in `regression_scope`.
- **Archived dev sets:** `oss_manifest.json` (10 Python) and `oss_ts_manifest.json` (6 TS/JS) verify targeted test files only and had no baseline arm.
- **Small synthetic guard sample:** Only `sample_bug_19` tests unreproducible abort in the 20-fixture synthetic suite, so statistical false-positive PR rates are not claimed from `n=1`.

---

## License

[MIT](LICENSE) — Copyright (c) 2026 Anurag Jaiswal.
