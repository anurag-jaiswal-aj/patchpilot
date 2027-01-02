# PatchPilot — Workspace Rules

## Project Goal
Autonomous CI & Production Incident Remediation Agent built on a strict $0 stack.
Core pipeline: Ingest failure -> Hybrid Retrieve -> Reproduce failing test in isolated sandbox -> Patch -> Verify -> Risk Gate -> Draft PR / HITL Approval.

## Monorepo Layout
- `apps/api/` — Python 3.11+, FastAPI, LangGraph, Pydantic v2, Docker SDK, Vercel Sandbox, Langfuse
- `apps/web/` — Next.js (App Router), TypeScript, Tailwind CSS (minimalist high-contrast dark mode)
- `evals/` — Curated bug fixtures, paced eval runner, saved JSON traces

## Non-Negotiable Architecture Constraints
1. **Reproduce-Before-Fix:** The state machine must NEVER generate a patch until a failing test reproduces the exact error inside the sandbox. If reproduction fails, abort cleanly.
2. **Sandbox Isolation:** All untrusted code execution goes through a `SandboxProvider` abstract interface (`docker_impl.py` for local dev, `vercel_impl.py` for cloud, `ci_runner_impl.py` for GitHub Actions `linux_pid_netns`). Local Docker containers must run with `network_disabled=True`, memory/CPU limits, a 60s command timeout, and guaranteed cleanup in `finally` blocks.
3. **Hard Budgets:** Every agent run enforces strict caps: max 11 graph steps (1 node execution = 1 step; patch requires >= 4 steps remaining), max 3 patch retries, and max 120s total wall-clock time.
4. **$0 Free-Tier Safety:**
   - Primary LLM router uses Google AI Studio (`gemini-3.5-flash-lite` for triage/parsing, `gemini-3.8-flash` for patching) with Groq fallback/comparison (`openai/gpt-oss-120b` or `qwen/qwen3.8-27b`).
   - All LLM calls must handle HTTP `429` with exponential backoff + jitter and an in-process token-bucket rate limiter.
   - Never use tight Redis polling loops (Upstash free-tier command cap).
   - Never add paid-only services or require a credit card to run locally.

## Coding & Verification Standards
- Keep code clean, modular, strictly typed (Python type hints + Pydantic v2; TypeScript without `any`), and free of obvious filler comments.
- Never hardcode API keys; read all secrets from `.env` via `pydantic-settings`.
- End every backend change by running `pytest` and every frontend change by running `npm run build`.
