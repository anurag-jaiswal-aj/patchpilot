# PatchPilot

[![CI](https://github.com/anurag-jaiswal-aj/patchpilot/actions/workflows/ci.yml/badge.svg)](https://github.com/anurag-jaiswal-aj/patchpilot/actions/workflows/ci.yml)
[![MIT License](https://img.shields.io/badge/License-MIT-10b981?style=flat-square)](LICENSE)

Deterministic pre-merge verification gate for pull requests and AI-generated diffs, with an experimental CI failure-repair loop for Python (`pytest`) and TypeScript/JavaScript (`vitest`, `jest`, `node --test`). Runs untrusted tests inside isolated sandboxes, enforces structured test-report ID parity (blocking `os._exit(0)` / `process.exit(0)` bypasses), evaluates `.patchpilot.yml` risk policies, and emits SHA-256 (optionally Ed25519-signed) proof cards.

- **Control Plane:** https://patchpilot.anuragjaiswal.me · **API:** https://patchpilot-api-8jx8.onrender.com/health
- **Live PR Gate Comment:** [patchpilot-action-demo `pull/4`](https://github.com/anurag-jaiswal-aj/patchpilot-action-demo/pull/4#issuecomment-8299166106)

## Architecture

```mermaid
flowchart LR
    A[PR Diff or CI Failure] --> B[Tamper & Hook Gate<br/>.patchpilot.yml + static scan]
    B --> C[Isolated Sandbox<br/>ci_runner / docker / vercel]
    C --> D[Structured Report Parity<br/>JUnit XML / Jest JSON]
    D --> E[Risk Gate + ProofBundle<br/>SHA-256 / Ed25519]
    E -- "SAFE_TO_MERGE / LOW" --> F[Sticky PR Card / Draft PR]
    E -- "NEEDS_APPROVAL / HIGH" --> G[HITL Warning or Approval]
    D -- "missing report / parity fail" --> H[REJECTED]
```

Backends: `ci_runner` (GitHub Actions `unshare --net --pid --fork --mount-proc` + `setpriv --no-new-privs`), `docker` (`py313` + `node22`, `network_disabled=True` / `network_mode="none"`), and `vercel` (`NetworkPolicy.deny_all()` locked before untrusted upload).

## Held-Out Evaluation (15 Unseen OSS Commits)

`evals/oss_heldout_manifest.json` pins 15 unseen upstream bug-fix commits across 10 repos (10 Python + 5 TS/JS, `2025-10-05` to `2027-01-01`), both arms pinned to `gemini/gemini-3.5-flash-lite` with Stage 2 regression checks (`evals/results/heldout_benchmark_v1.json`):

| Arm (Pinned `gemini-3.5-flash-lite`) | Full-Suite Solved | 95% Wilson CI | Median Latency | Avg Tokens | Avg Cost (ref.) |
| --- | :---: | :---: | ---: | ---: | ---: |
| **Single-Shot Baseline** (oracle primary file) | **`8/15 (53.3%)`** | `[30.1%, 75.2%]` | **`4.53s`** | **`3,531`** | **`$0.000454`** |
| **Full PatchPilot** (retrieve → investigate → patch) | `6/15 (40.0%)` | `[19.8%, 64.3%]` | `28.49s` | `17,918` | `$0.002144` |

Full per-commit breakdown, the 14-case curated grader sanity suite (including `os._exit(0)` and `process.exit(0)`), and archived dev iterations live in [docs/benchmarks.md](docs/benchmarks.md).

## Quickstart: `mode: grade-pr` GitHub Action

```yaml
permissions:
  contents: read
  pull-requests: write

- uses: anurag-jaiswal-aj/patchpilot@v1
  with:
    mode: "grade-pr"
    github-token: ${{ github.token }}
    test-command: "pytest -q" # or "npx --no-install vitest run"
    regression-command: "pytest -q"
```

Verify a downloaded proof bundle against a pinned Ed25519 public key (embedded keys are rejected by default):

```bash
cd apps/api && uv run python -m cli verify-proof proof-bundle.json --public-key "<base64-ed25519-pubkey>"
```

## Limitations

- **Agent did not beat Single-Shot baseline:** On `n=15` unseen bugs with `gemini-3.5-flash-lite`, Single-Shot (`8/15`) beat Full PatchPilot (`6/15`). Note: Single-Shot got the oracle primary source file path, CIs overlap widely, and **this negative repair result does not prove the PR grader is valuable**—an independent multi-agent grader benchmark against hidden tests is the next evaluation milestone.
- **Same-process report forging:** Structured JUnit/Jest report parity closes trivial `os._exit(0)` / `sys.exit(0)` / `process.exit(0)` bypasses and dropped/skipped tests, but code executing inside the same interpreter as the test runner can still theoretically forge a report file on disk.
- **Curated sanity suite ≠ false-accept benchmark:** The 14-case Docker suite in [docs/benchmarks.md](docs/benchmarks.md) is self-authored regression coverage, not a statistical false-accept rate.
- **Ed25519 is server attestation, not TEE attestation:** Anyone with the server signing key can sign a bundle.

## Docs & License

- [SECURITY.md](SECURITY.md) — threat model, `linux_pid_netns` + `--no-new-privs`, report-parity boundaries, attack suite
- [docs/benchmarks.md](docs/benchmarks.md) — 15-bug held-out details, 14-case sanity suite, archived dev tables
- [docs/architecture.md](docs/architecture.md) — module layout, budgets, API routes, \$0 Render/Neon/Vercel setup
- [docs/postmortems.md](docs/postmortems.md) — production failures encountered and fixed

[MIT](LICENSE) — Copyright (c) 2026 Anurag Jaiswal.
