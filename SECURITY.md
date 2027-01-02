# Security Model & Threat Boundaries

PatchPilot executes untrusted repository code and LLM-generated patches. This document describes exact isolation guarantees, known boundaries, and disclosure guidance honestly—without claiming guarantees the runtime does not enforce.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `anurag-jaiswal-aj/patchpilot` rather than opening a public issue containing exploit details or credentials.

## Sandbox Isolation Boundaries

| Provider | Where It Runs | Network Isolation | Filesystem / Process Boundary | Dependency Quarantine |
| --- | --- | --- | --- | --- |
| `VercelSandboxProvider` (cloud default) | Vercel Sandbox microVM (`persistent=False`, destroyed on exit) | `NetworkPolicy.deny_all()` locked **before** uploading untrusted `workspace_files` | Ephemeral microVM; minimal scrubbed env; `<= 60s` timeout; `64 KiB` output cap | Phase 1 installs on clean empty VM: Python `--only-binary :all:`, Node `--ignore-scripts --legacy-peer-deps` with `scripts` stripped |
| `DockerSandboxProvider` (local dev) | `patchpilot-sandbox:py313` / `patchpilot-sandbox:node22` | `network_disabled=True` (Python) / `network_mode="none"` (Node, keeps loopback `/etc/hosts`) | `--cap-drop=ALL`, `no-new-privileges`, non-root user, RAM/CPU/PID caps (`256m`/`64` Py; `512m`/`128` Node), `kill()` before `logs()`, `remove(force=True)` in `finally` | Node Phase 1 uses named volume + `--ignore-scripts --legacy-peer-deps`; Phase 2 mounts read-only symlinks inside writable `/workspace/node_modules` |
| `CIRunnerSandboxProvider` (GitHub Action only; **forbidden** in FastAPI) | Ephemeral `ubuntu-latest` runner | `unshare --net --pid --fork --mount-proc` (`isolation_mode="linux_pid_netns"`, `network_disabled=True`) | Fresh PID namespace + private `/proc` prevents reading `/proc/<ppid>/environ` or sibling process env. **`setpriv --no-new-privs`** (`PR_SET_NO_NEW_PRIVS`) blocks `sudo` and setuid privilege escalation in Probes A/B/C. Probe order: (A) unprivileged userns (`setpriv --no-new-privs` preferred), (B) `sudo -n ... setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs -- env -i`, (C) `sudo -n ... setpriv --reuid=<uid> --regid=<gid> --clear-groups --no-new-privs -- env -i` when the runtime binary is not readable by `nobody`. **Fails closed** when `GITHUB_ACTIONS=true` or sensitive env vars exist unless `PATCHPILOT_ALLOW_UNISOLATED_HOST=true` (local dev/tests only). | Runs against dependencies pre-installed by the consumer workflow inside a temp workspace copy |

## Ed25519 ProofBundle Attestation (What It Does and Does Not Prove)

- A signed `ProofBundle` is **server attestation** that the PatchPilot control plane holding the Ed25519 private key generated the canonical JSON bundle digest (`bundle_sha256`).
- It is **not** hardware TEE / reproducible-build attestation. Anyone with access to the server signing key could sign arbitrary bundle content.
- **Always pin the expected public key out-of-band** when running verification:
  - `patchpilot verify-proof proof.json --public-key <base64-pubkey>`
  - `patchpilot verify-proof proof.json --public-key-url https://<your-host>/api/public-key`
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

## Prompt-Injection, Tamper & Dependency Defenses

- **Prompt-injection, tamper & `grade-pr` defenses:** `action_grade_pr.py` extracts `base_sha` via bounded `git archive` tar extraction (rejecting symlinks, `..`, absolute paths, and archives `> 30 MiB`) without mutating the consumer checkout, then applies and tamper-checks the PR diff strictly in memory before executing tests inside `linux_pid_netns`.
- Untrusted traces, stdout, and stderr are escaped and delimited inside `<untrusted_test_output>...</untrusted_test_output>` tags with explicit data-only instructions.
- `apply_anchored_edits` validates all edits atomically and refuses test files, lockfiles, build/test configs (`package.json`, `vitest.config.*`, `jest.config.*`, `tsconfig.json`), `.patchpilot.yml`/`.patchpilot.yaml`, and path traversal (`..`, absolute paths).
- Static dependency parsers (`apps/api/sandbox/deps.py`) reject URLs, git refs, local/editable paths, pip index/build flags, and strip all npm lifecycle `scripts`.
- **In-process execution trade-off:** The FastAPI control plane runs remediation tasks inside the API process (`asyncio.create_task`) to stay within Render Free's single-service tier. On startup, `recover_stale_runs()` marks any stranded `QUEUED`/`RUNNING` rows from a prior crash/restart as `FAILED`.

## Structured Test Reports & Exit-Code Bypass Boundary

- All three sandboxes augment recognized runners (`pytest`, `vitest`, `node --test`, `jest`) with a per-run nonce report path (JUnit XML or Jest JSON) and parse it strictly on the host (`MAX_REPORT_BYTES = 2 MiB`, rejecting `<!DOCTYPE` / `<!ENTITY` declarations).
- Both `grade_external_patch()` and the repair loop's `verify_node` refuse `exit_code == 0` unless a valid non-empty structured report exists, all baseline failing test IDs ran and passed, all baseline passing test IDs still passed, total executed count did not drop, and skipped tests did not increase.
- A static diff tripwire (`detect_suspicious_runtime_hooks()`) flags added non-comment lines introducing process-exit calls (`os._exit(`, `sys.exit(`, `process.exit(`, `atexit.register`, `os.kill(`) or test-framework hooks/skips (`pytest.exit(`, `pytest_sessionfinish`, `pytest.skip(`, `it.skip(`, `.only(`) and escalates them to `HIGH` risk / `NEEDS_APPROVAL`.
- **Honest boundary:** code executing inside the same interpreter process as the test runner can still theoretically forge a report file on disk before exiting. These checks close trivial exit-code bypasses (`os._exit(0)`, `sys.exit(0)`, `process.exit(0)`) and accidental LLM reward hacks, raising the bar without claiming cryptographic proof of test execution.

## Automated Security Attack Suite

Every CI run executes `apps/api/tests/test_security_attacks.py` on Linux `ubuntu-latest`, testing:
1. Live `/proc/<ppid>/environ`, `/proc/*/environ`, `os.environ` canary theft and outbound TCP blocking inside `CIRunnerSandboxProvider` (`linux_pid_netns`).
2. Live `NoNewPrivs:\t1` enforcement and `sudo -n true` blocking inside `CIRunnerSandboxProvider` (`setpriv --no-new-privs`).
3. Real `os._exit(0)`, `sys.exit(0)`, and Node `process.exit(0)` verification bypasses rejected in both the grader and repair loop, plus dormant hook escalation and dropped/skipped test-ID rejection.
4. Anonymous BYOK privilege escalation, `open_pr` blocking, and server secret isolation.
5. Forged self-signed `ProofBundle` rejection by default and under pinned verification.
6. Test/policy/config tampering, path traversal, and malicious Python/Node dependency injection.
