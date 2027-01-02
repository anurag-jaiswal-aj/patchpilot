# Security Model & Threat Boundaries

PatchPilot executes untrusted repository code and LLM-generated patches. This document describes exact isolation guarantees, known boundaries, and disclosure guidance honestly—without claiming guarantees the runtime does not enforce.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `anurag-jaiswal-aj/patchpilot` rather than opening a public issue containing exploit details or credentials.

## Sandbox Isolation Boundaries

| Provider | Where It Runs | Network Isolation | Filesystem / Process Boundary | Dependency Quarantine |
| --- | --- | --- | --- | --- |
| `VercelSandboxProvider` (cloud default) | Vercel Sandbox microVM (`persistent=False`, destroyed on exit) | `NetworkPolicy.deny_all()` locked **before** uploading untrusted `workspace_files` | Ephemeral microVM; minimal scrubbed env; `<= 60s` timeout; `64 KiB` output cap | Phase 1 installs on clean empty VM: Python `--only-binary :all:`, Node `--ignore-scripts --legacy-peer-deps` with `scripts` stripped |
| `DockerSandboxProvider` (local dev & `ubuntu-latest` `auto` default for stdlib Python / Node) | `patchpilot-sandbox:py313` / `patchpilot-sandbox:node22` | `network_mode="none"` (no external egress, loopback `/etc/hosts` retained) | `read_only=True` container rootfs, `--cap-drop=ALL`, `no-new-privileges`, non-root user, RAM/CPU/PID caps (`256m`/`64` Py; `512m`/`128` Node), scratch-only bind mounts (`/workspace`, `/pp-reports`), `kill()` before `logs()`, `remove(force=True)` in `finally` (`fs_isolated=True`) | Node Phase 1 uses named volume + `--ignore-scripts --legacy-peer-deps`; Phase 2 mounts read-only at `/opt/patchpilot-deps` inside `read_only=True` container |
| `CIRunnerSandboxProvider` (GitHub Action fallback for third-party Python / pnpm / native-addon Node envs; **forbidden** in FastAPI) | Ephemeral `ubuntu-latest` runner | `sudo -n unshare --net --pid --mount --fork --mount-proc` (`isolation_mode="linux_isolated_nobody"`, `network_disabled=True`) brings up only private-netns loopback (`ip link set lo up`, matching `docker --network=none`) so local IPC (e.g., Miniflare/`workerd` on `127.0.0.1`) works while host `127.0.0.1` listeners and external networks stay unreachable | Private mount namespace wipes `/tmp`, `/var/tmp`, & `/dev/shm` (`tmpfs`), masks `/srv`, `/root`, `/home`, `/var/www`, `/media`, `$HOME`, `$GITHUB_WORKSPACE`, `$RUNNER_TEMP`, and host git root with read-only empty `tmpfs` (rebinding only detected Python/runtime venv read-only), remounts `/` and remaining non-sandbox submounts read-only (`mount -o remount,bind,ro`), and executes strictly as UID/GID `65534` (`nobody`) via `setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs -- env -i`. Same-UID `sudo` fallback and unprivileged `unshare` without `--no-new-privs` are removed. **Fails closed** if `remount,bind,ro /` or probes fail when `GITHUB_ACTIONS=true` or sensitive env vars exist unless `PATCHPILOT_ALLOW_UNISOLATED_HOST=true` (local dev/tests only). (`fs_isolated=True`) | Pre-installed host `node_modules` dirs are mounted via ephemeral RAM-backed `overlayfs` (read-only `lowerdir` + RAM `upperdir`, skipping symlinks before creating/chmodding `.vite-temp`/`.vite`/`.mf`/`.vitest-cache`/`.cache` `0777`, `remount,ro,bind` fallback) so host `node_modules` and symlink targets are never mutated; Python deps run from read-only host venv inside an isolated `0777` scratch workdir |

## Ed25519 ProofBundle Attestation (What It Does and Does Not Prove)

- A signed `ProofBundle` is **server attestation** that the PatchPilot control plane holding the Ed25519 private key generated the canonical JSON bundle digest (`bundle_sha256`).
- It is **not** hardware TEE / reproducible-build attestation. Anyone with access to the server signing key could sign arbitrary bundle content.
- **Always pin the expected public key out-of-band** when running verification:
  - `cd apps/api && uv run python -m cli verify-proof proof.json --public-key <base64-pubkey>`
  - `cd apps/api && uv run python -m cli verify-proof proof.json --public-key-url https://<your-host>/api/public-key`
- By default, `verify-proof` and `verify_proof_signature()` **refuse** to trust a public key embedded inside the bundle itself. Passing `--allow-untrusted-embedded-key` prints a warning and verifies internal consistency only—never provenance.

## Control Plane Authentication, BYOK & Secret Isolation

- **Fail-closed production auth:** When `APP_ENV=production`, startup aborts if `PATCHPILOT_API_TOKEN` is unset, and protected routes fail closed with HTTP `503`.
- **Anonymous public BYOK disabled by default:** `ALLOW_PUBLIC_BYOK_RUNS=false` requires a valid `PATCHPILOT_API_TOKEN` on `POST /api/runs`, even when callers send `X-Gemini-Api-Key`. Public visitors can browse persisted runs, inspect Proof Bundles, and use Replay Mode without consuming host sandbox compute.
- **Defense-in-depth when self-hosters enable `ALLOW_PUBLIC_BYOK_RUNS=true`:**
  - `open_pr=true` is rejected with HTTP `403`, and `publisher.open_draft_pr()` is never called (`pr.skipped_byok`).
  - Host `GITHUB_TOKEN`, `GEMINI_API_KEY`, and `GROQ_API_KEY` are never passed into a BYOK run; single-key Gemini BYOK runs skip cross-model auditing cleanly instead of spending host quota.
  - Per-IP sliding-window rate limiting uses the rightmost `X-Forwarded-For` entry only when `TRUST_PROXY_HEADERS=true`.
- **Action telemetry ingest:** `POST /api/runs/ingest-action` requires `PATCHPILOT_API_TOKEN` (fail-closed `401`), verifies `bundle_sha256`, and validates any attached signature against the pinned server key when configured.
- **No `/api/webhooks/github` stub:** Unwired webhook endpoints are intentionally omitted until backed by real queued execution.

## Pre-Sandbox GitHub Actions Trust Boundary

- Any workflow step running `pip install`, `npm ci`, or `pytest` on PR code *before* `patchpilot@v1` executes untrusted PR code directly on the runner with the job's permissions before PatchPilot's sandbox starts.
- On `pull_request`, a PR can edit `.github/workflows/*.yml` itself; enforce branch protection / CODEOWNERS / required status checks rather than relying on the PR's own workflow file as a security boundary.

## Prompt-Injection, Tamper & Dependency Defenses

- **Prompt-injection, tamper & `grade-pr` defenses:** `action_grade_pr.py` enumerates every changed path using `git diff --raw -z --no-renames --no-ext-diff --ignore-submodules=none` and reads raw git blobs (`git cat-file blob`) directly so `.gitattributes` rules (e.g., `*.py -diff`), custom diff drivers, and `.gitmodules` `ignore = all` entries cannot blind verification. Shallow checkouts run a bounded deepen fetch (up to 3× `--deepen=50`) and escalate to `NEEDS_APPROVAL` (`SHALLOW_MERGE_BASE_MISSING`) when `merge-base` cannot be resolved rather than diffing against stale `base_sha`. Binaries, symlinks (`120000`), mode changes (`100644 -> 100755`), submodules (`160000`), `.gitattributes`, `.gitmodules`, newly added top-level Python modules shadowing `sys.stdlib_module_names` or installed packages (`SHADOWS_STDLIB_OR_PACKAGE`), and build/deploy scripts (`*.sh`, `Makefile`, `setup.py`, `setup.cfg`, etc.) escalate to `NEEDS_APPROVAL` (`HIGH` risk), and any unaccounted-for changed path fails closed (`REJECTED` / `UNACCOUNTED_CHANGES`). `base_sha` extraction uses bounded `git archive` tar extraction (up to `64 MiB` local seed; rejecting symlinks, `..`, absolute paths, `.git`, and `.env*` files) without mutating the consumer checkout. Runner-shadowing files (`pytest.py`, `_pytest.py`, `sitecustomize.py`, `usercustomize.py`, `*.pth`, `pytest/__init__.py`, `_pytest/**`, `node_modules/**`, `.pnp.cjs`, `.pnp.loader.mjs`), test/fixture files (`conftest.py`, `tests/**`, etc.), `.patchpilot.yml`, `pyproject.toml`, `package.json`, lockfiles, and traversal paths remain hard-blocked (`REJECTED` / `TAMPER_DETECTED`), while `.github/workflows/**` files escalate unconditionally to `NEEDS_APPROVAL`. REST-API diff fallback without local commit objects also escalates to `NEEDS_APPROVAL`. `validate_test_command` validates `--ignore=<safe_rel_path>` / `--ignore <safe_rel_path>` strictly as relative paths (rejecting `..`, leading `/`, `.git`, and shell metacharacters).
- **Strict proof schema:** `ProofBundle` and all nested Pydantic proof models enforce `extra="forbid"`, and `verify-proof` also recomputes `bundle_sha256` against the raw parsed dict to match the browser verifier (rejecting injected extra unsigned fields).
- Untrusted traces, stdout, and stderr are escaped and delimited inside `<untrusted_test_output>...</untrusted_test_output>` tags with explicit data-only instructions.
- `apply_anchored_edits` validates all edits atomically and refuses test files, lockfiles, build/test configs (`package.json`, `vitest.config.*`, `jest.config.*`, `tsconfig.json`), `.patchpilot.yml`/`.patchpilot.yaml`, and path traversal (`..`, absolute paths).
- Static dependency parsers (`apps/api/sandbox/deps.py`) reject URLs, git refs, local/editable paths, pip index/build flags, and strip all npm lifecycle `scripts`.
- **In-process execution trade-off:** The FastAPI control plane runs remediation tasks inside the API process (`asyncio.create_task`) to stay within Render Free's single-service tier. On startup, `recover_stale_runs()` marks any stranded `QUEUED`/`RUNNING` rows from a prior crash/restart as `FAILED`.

## Structured Test Reports & Exit-Code Bypass Boundary

- All sandboxes augment recognized runners (`pytest`, `vitest`, `node --test`, `jest`) with a per-run nonce report path (JUnit XML or Jest JSON) and read it on the host via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + regular-file `stat.S_ISREG` verification (`MAX_REPORT_BYTES = 2 MiB`, rejecting symlinks, FIFOs, and `<!DOCTYPE` / `<!ENTITY` XML declarations).
- Static `package.json` inspection (`resolve_npm_test_command()`) safely resolves trivial `npm test` scripts to allowlisted direct runners (`vitest`, `jest`, `node --test`) so structured reports run; unresolved/opaque `npm test` scripts or commands without a structured report format (`report_format is None`) fail closed to `NEEDS_APPROVAL` / `HIGH` risk (`NO_STRUCTURED_REPORT`), never `CHECKS_PASSED` or `LOW` auto-PR.
- Both `grade_external_patch()` and the repair loop's `verify_node` refuse `exit_code == 0` unless a valid non-empty structured report exists and multiset (`collections.Counter`) test-ID parity passes: every baseline failing test ID passed, every baseline passing test ID count passed, total executed count did not drop, and skipped tests did not increase (blocking duplicate-ID swaps).
- A static diff tripwire (`detect_suspicious_runtime_hooks()`) flags added non-comment lines introducing process-exit calls (`os._exit(`, `sys.exit(`, `process.exit(`, `atexit.register`, `os.kill(`) or test-framework hooks/skips (`pytest.exit(`, `pytest_sessionfinish`, `pytest.skip(`, `it.skip(`, `.only(`) and escalates them to `HIGH` risk / `NEEDS_APPROVAL`.
- **Honest boundary:** Code executing inside the same interpreter process as the test runner can write a valid report file directly to the report path before exiting, bypassing in-process parity checks. That is why PatchPilot emits **`CHECKS_PASSED`** (checks ran cleanly) rather than claiming cryptographic proof of test execution.

## Automated Security Attack Suite

Every CI run executes `apps/api/tests/test_security_attacks.py` on Linux `ubuntu-latest`, testing:
1. Live host-repo `.git/config` and `/srv` `.env` read masking, `/opt`/root read-only remount blocking (verifying non-sandbox host writes fail as `nobody`), `/proc/<ppid>/environ` canary theft blocking, private netns `127.0.0.1` loopback allowance alongside host `127.0.0.1` listener and outbound `1.1.1.1:443` blocking inside `CIRunnerSandboxProvider` (`linux_isolated_nobody`).
2. Live host `node_modules` immutability under RAM-backed `overlayfs` (allowing ephemeral `.vite-temp` cache writes in RAM `upperdir` while blocking host `node_modules/pkg/index.js` mutation and refusing to `chmod` through `node_modules/.cache` symlinks on Linux CI).
3. Live `git diff --raw -z --no-renames` end-to-end attack coverage: `.gitattributes` (`*.py -diff`) hiding broken code/gutted tests/workflow edits, binary changes, symlinks, mode changes (`chmod +x`), submodules, runner-shadowing modules (`pytest.py`, `sitecustomize.py`), build/deploy scripts (`deploy.sh`, `Makefile`, `setup.py`), and injected unsigned `ProofBundle` fields rejected by Python `verify-proof`.
4. Live `NoNewPrivs:\t1` enforcement, `sudo -n true` blocking, and fail-closed refusal of same-UID / non-isolated fallbacks inside `CIRunnerSandboxProvider`.
5. POSIX FIFO non-blocking `O_NONBLOCK` rejection on report paths, opaque `npm test` fail-closed escalation (`NEEDS_APPROVAL`), and multiset duplicate test-ID swap rejection (`TEST_PARITY_FAILED`).
6. Real `os._exit(0)`, `sys.exit(0)`, and Node `process.exit(0)` verification bypasses rejected in both the grader and repair loop, plus dormant hook escalation and dropped/skipped test-ID rejection.
7. `allow_new_files=True` tamper smuggling (`conftest.py`, new tests, `.patchpilot.yml`, `package.json`, `../`), monorepo out-of-workdir workflow escalation vs. test tamper blocking, `_stage_seed_repo_files` symlink/secret filtering, and `pytest --ignore` path injection rejection.
8. Anonymous BYOK privilege escalation, `open_pr` blocking, and server secret isolation.
9. Forged self-signed `ProofBundle` rejection by default and under pinned verification.
10. Test/policy/config tampering, path traversal, and malicious Python/Node dependency injection.

## Known Limitations & Issues

- Cross-model LLM auditor (`auditor.py`) fails open (`approved=True`) on transient API errors/timeouts and inspects the first `12,000` characters of the diff.
- Sticky PR comment lookup matches the PatchPilot marker comment without restricting to a specific bot login.
- Diff hunk parser rejects files containing raw form-feed (`\x0c`) characters (`Unexpected line inside hunk`).
- Frontend `npm audit` reports transitive Next.js/PostCSS advisories; example workflows use major tags (`setup-uv@v5`) rather than commit SHAs.
