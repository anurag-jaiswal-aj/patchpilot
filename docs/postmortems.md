# Production Failure Modes & Postmortems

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

6. **Parent `/proc/<ppid>/environ` exposure under netns-only isolation:**
   An independent security audit flagged that `unshare --net` alone (or same-UID `sudo setpriv`) still leaves parent process secrets readable via `/proc/<ppid>/environ`, and that default `verify-proof` trusted the public key embedded inside the bundle JSON.
   - **Fix (`v1.8.0`):** Upgraded `CIRunnerSandboxProvider` to `unshare --net --pid --fork --mount-proc` (`linux_pid_netns`, dropping to `nobody` `65534` via Probe B when the binary is readable, failing closed in CI or whenever sensitive env vars exist), pinned `verify_proof_signature` / `verify-proof` to require `--public-key` or `--public-key-url` by default, locked down anonymous BYOK runs (`ALLOW_PUBLIC_BYOK_RUNS=false` + zero server key fallback), and added `apps/api/tests/test_security_attacks.py` running on Linux CI.

7. **`" ".join(regression_command)` splitting `pytest -k "..."` into `exit=4`:**
   On the frozen 48-patch hidden-test benchmark, `grader.py` flattened `Sequence[str]` commands via `" ".join(...)` before passing them to `validate_test_command(...)`, splitting quoted `-k "not eth_address"` / multi-word expressions on spaces into spurious `exit=4` pytest errors (`grader_multiagent_v1.json`).
   - **Fix (`v2.3.1`):** Updated `validate_test_command(raw: str | Sequence[str])` in `apps/api/agent/languages.py` and `apps/api/agent/grader.py` to validate list/tuple argv tokens directly without flattening and re-splitting.

8. **Vite 8 `EROFS` on read-only `node_modules/.vite-temp` & missing monorepo assets:**
   Live consumer testing on `shared-bill-splitter` and `kjhwr-7m2q` exposed two real-world Linux sandbox failures: Vite 8's `loadConfigFromBundledFile` catches `EACCES` on `node_modules/.vite-temp` creation but crashes on `EROFS` from `mount -o remount,ro,bind`, while sibling monorepo imports (`../../web/...`) and committed `>256 KiB` binaries (`analytics.db`) were omitted from `load_workspace()` and blocked behind `0o755` `runner`-owned scratch dirs.
   - **Fix (`v2.4.1`):** Mounted `node_modules` via ephemeral RAM-backed `overlayfs` (`lowerdir` read-only, RAM `upperdir`, `0777` `.vite-temp`/`.vite`/`.mf`/`.vitest-cache`/`.cache`, preserving `remount,ro,bind` fallback), seeded non-secret `git archive <base_sha>` sibling/binary files safely (`_stage_seed_repo_files`), and made ephemeral scratch subdirs `0o777` for `nobody`.

9. **Miniflare/`workerd` `ENETUNREACH` (`No such module "cloudflare:test-internal"`) under `unshare --net`:**
   After RAM `overlayfs` unblocked Vitest config loading on `shared-bill-splitter`, `@cloudflare/vitest-plugin` failed starting `workerd` because Miniflare wires `moduleFallback` to `127.0.0.1:<port>`, and a fresh Linux `unshare --net` namespace leaves `lo` in `DOWN` state.
   - **Fix (`v2.4.2`):** Brought up `lo` (`ip link set lo up`) inside the isolated `netns` in `_MOUNT_ISOLATION_SCRIPT` (matching `docker --network=none`) and added a Linux CI attack test proving private `127.0.0.1` loopback works while host `127.0.0.1` listeners and external networks stay unreachable.
