from __future__ import annotations

import json
import random
from types import SimpleNamespace
from typing import Any, TypeVar

from pydantic import BaseModel

from agent.graph import _extract_failure_tail, run_remediation
from agent.investigator import (
    InvestigationAction,
    InvestigationToolArgs,
    InvestigationTurn,
    extract_failing_test_context,
    list_symbols,
    read_file_lines,
    run_investigation,
    search_workspace,
    should_skip_investigation,
)
from agent.router import LLMResponse, LLMRouter, TokenBucketRateLimiter
from agent.schemas import (
    AuditLLMOutput,
    FailureReport,
    FileEdit,
    LLMUsageRecord,
    ModelTask,
    PatchProposal,
    RunStatus,
    TriageResult,
)
from config import Settings
from sandbox.base import ExecutionResult, SandboxProvider

TModel = TypeVar("TModel", bound=BaseModel)


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class _FakeRateLimitError(Exception):
    def __init__(self, code: int = 429) -> None:
        super().__init__(f"HTTP {code}")
        self.code = code


def test_list_symbols_python_and_ts() -> None:
    ws = {
        "src/core.py": (
            "def top_fn(a: int, b: str = 'x') -> int:\n"
            "    return a\n"
            "\n"
            "class Engine:\n"
            "    def run(self, flag: bool) -> None:\n"
            "        pass\n"
            "\n"
            "    async def flush(self) -> int:\n"
            "        return 1\n"
        ),
        "src/parser.ts": (
            "export interface ParseOpts {\n"
            "  strict: boolean;\n"
            "}\n"
            "export type Token = string;\n"
            "export function parseLine(raw: string): Token {\n"
            "  return raw.trim();\n"
            "}\n"
            "export class Scanner {\n"
            "  next() { return ''; }\n"
            "}\n"
            "export const DEFAULT_MODE = 'fast';\n"
        ),
    }

    py_out = list_symbols("src/core.py", ws)
    assert "L1-L2  def top_fn(a, b)" in py_out
    assert "L4-L9  class Engine" in py_out
    assert "L5-L6  def Engine.run(self, flag)" in py_out
    assert "L8-L9  async def Engine.flush(self)" in py_out

    ts_out = list_symbols("src/parser.ts", ws, language="node")
    assert "L1-L3  interface ParseOpts" in ts_out
    assert "L4-L4  type Token" in ts_out
    assert "L5-L7  function parseLine" in ts_out
    assert "L8-L10  class Scanner" in ts_out
    assert "L11-L11  const DEFAULT_MODE" in ts_out

    missing = list_symbols("core.py", ws)
    assert "Path not found in workspace" in missing
    assert "src/core.py" in missing


def test_search_workspace_literal_regex_prefix_and_redos_guard() -> None:
    ws = {
        "src/a/one.py": "def compute_total(x):\n    return x * 2\n",
        "src/b/two.py": "def compute_tax(x):\n    return x + 1\n",
        "node_modules/pkg/index.js": "compute_total\n",
    }

    lit = search_workspace("COMPUTE_", ws, "src/a/")
    assert "src/a/one.py:1" in lit
    assert "src/b/two.py" not in lit
    assert "node_modules/" not in lit

    rgx = search_workspace(r"compute_(total|tax)", ws, use_regex=True)
    assert "src/a/one.py:1" in rgx
    assert "src/b/two.py:1" in rgx

    bad_redos = search_workspace(r"(a+)+$", ws, use_regex=True)
    assert "safety guard" in bad_redos

    too_long = search_workspace("x" * 121, ws)
    assert "120 character limit" in too_long


def test_read_file_lines_clamps_to_120_and_marks_test_readonly() -> None:
    ws = {
        "src/big.py": "\n".join(f"line_{i} = {i}" for i in range(1, 201)) + "\n",
        "tests/test_sample.py": "def test_ok():\n    assert 1 == 1\n",
    }

    big_out = read_file_lines("src/big.py", 10, 200, ws)
    assert "[clamped to 120 lines]" in big_out
    assert "FILE: src/big.py (lines 10-129 of 200)" in big_out
    assert "10 | line_10 = 10" in big_out
    assert "129 | line_129 = 129" in big_out
    assert "130 | line_130 = 130" not in big_out

    test_out = read_file_lines("tests/test_sample.py", 1, 10, ws)
    assert "[READ-ONLY TEST FILE — DO NOT EDIT]" in test_out
    assert "1 | def test_ok():" in test_out


def test_extract_failing_test_context_pytest_class_and_vitest() -> None:
    ws = {
        "tests/test_foo.py": (
            "class TestBar:\n"
            "    def test_other(self):\n"
            "        assert True\n"
            "\n"
            "    def test_target(self):\n"
            "        expected = 42\n"
            "        assert expected == 99\n"
        ),
        "tests/foo.test.ts": (
            "import { describe, it, expect } from 'vitest';\n"
            "describe('calc', () => {\n"
            "  it('adds cleanly', () => {\n"
            "    expect(1 + 1).toBe(3);\n"
            "  });\n"
            "});\n"
        ),
    }

    py_trace = "FAILED tests/test_foo.py::TestBar::test_target - AssertionError: assert 42 == 99"
    py_ctx = extract_failing_test_context(py_trace, ws, language="python")
    assert "[READ-ONLY TEST FILE — DO NOT EDIT]" in py_ctx
    assert "5 |     def test_target(self):" in py_ctx
    assert "7 |         assert expected == 99" in py_ctx
    assert "test_other" not in py_ctx

    ts_trace = "FAIL tests/foo.test.ts\n× calc > adds cleanly\nAssertionError: expected 2 to be 3"
    ts_ctx = extract_failing_test_context(ts_trace, ws, language="node")
    assert "[READ-ONLY TEST FILE — DO NOT EDIT]" in ts_ctx
    assert "adds cleanly" in ts_ctx
    assert "expect(1 + 1).toBe(3);" in ts_ctx


def test_run_investigation_caps_at_4_calls_dedups_and_skips_tiny() -> None:
    tiny_ws = {"src/a.py": "def f(): return 1\n", "tests/test_a.py": "def test_f(): pass\n"}
    skip, reason = should_skip_investigation(tiny_ws)
    assert skip is True
    assert reason == "small_workspace"

    class _CountingRouter:
        def __init__(self, turns: list[InvestigationTurn]) -> None:
            self._turns = list(turns)
            self.calls = 0

        def generate_structured(
            self,
            task: ModelTask,
            *,
            system_instruction: str,
            prompt: str,
            schema: type[TModel],
            deadline: float | None = None,
        ) -> LLMResponse[TModel]:
            del task, system_instruction, prompt, deadline
            self.calls += 1
            turn = self._turns.pop(0)
            return LLMResponse(
                parsed=schema.model_validate(turn.model_dump()),
                usage=LLMUsageRecord(task=ModelTask.TRIAGE, provider="mock", model="m", attempts=1),
            )

    tiny_router = _CountingRouter([])
    triage = TriageResult(
        exception_type="AssertionError",
        error_message_snippet="boom",
        failing_test_id="tests/test_a.py::test_f",
        suspected_files=["src/a.py"],
        summary="bad",
    )
    skipped_res = run_investigation(
        workspace_files=tiny_ws,
        router=tiny_router,
        triage=triage,
        reproduction_trace="FAILED tests/test_a.py::test_f",
        retrieved=[],
    )
    assert skipped_res.skipped is True
    assert tiny_router.calls == 0

    # Large workspace triggers investigation and strictly enforces dedup + 4 tool calls cap.
    big_ws = {f"src/mod_{i}.py": f"def fn_{i}(x):\n    return x + {i}\n" * 60 for i in range(7)}
    big_ws["tests/test_mod.py"] = "def test_m():\n    assert False\n"
    big_router = _CountingRouter(
        [
            InvestigationTurn(
                actions=[
                    InvestigationAction(
                        tool="list_symbols", args=InvestigationToolArgs(path="src/mod_0.py")
                    ),
                    # Duplicate call -> must be deduplicated cleanly.
                    InvestigationAction(
                        tool="list_symbols", args=InvestigationToolArgs(path="src/mod_0.py")
                    ),
                    InvestigationAction(
                        tool="search_workspace", args=InvestigationToolArgs(query="fn_1")
                    ),
                    InvestigationAction(
                        tool="read_file_lines",
                        args=InvestigationToolArgs(path="src/mod_1.py", start_line=1, end_line=10),
                    ),
                ]
            ),
            InvestigationTurn(
                actions=[
                    InvestigationAction(
                        tool="read_file_lines",
                        args=InvestigationToolArgs(path="src/mod_2.py", start_line=1, end_line=10),
                    ),
                    # 5th unique tool call -> must be blocked by MAX_INVESTIGATION_TOOL_CALLS=4.
                    InvestigationAction(
                        tool="read_file_lines",
                        args=InvestigationToolArgs(path="src/mod_3.py", start_line=1, end_line=10),
                    ),
                ]
            ),
        ]
    )
    inv_res = run_investigation(
        workspace_files=big_ws,
        router=big_router,
        triage=triage,
        reproduction_trace="FAILED tests/test_mod.py::test_m",
        retrieved=[],
    )
    assert inv_res.skipped is False
    assert big_router.calls == 2
    assert len(inv_res.tool_calls) == 4
    assert "src/mod_1.py" in inv_res.files_inspected
    assert "src/mod_2.py" in inv_res.files_inspected
    assert "src/mod_3.py" not in inv_res.files_inspected


def test_router_429_cooldown_skips_exhausted_model_on_next_call() -> None:
    clock = _Clock()

    class _FakeGemini:
        def __init__(self) -> None:
            self.models: list[str] = []
            self.interactions = self

        def create(self, **kwargs: Any) -> Any:
            model = str(kwargs["model"])
            self.models.append(model)
            if model == "gemini-3.8-flash":
                raise _FakeRateLimitError(429)
            return SimpleNamespace(
                output_text=json.dumps({"val": "ok"}),
                usage=SimpleNamespace(total_input_tokens=10, total_output_tokens=5),
            )

    class _Schema(BaseModel):
        val: str

    gemini = _FakeGemini()
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        gemini_rpm=600.0,
        llm_max_backoff_retries=1,
        llm_base_backoff_seconds=1.0,
        llm_model_cooldown_seconds=60.0,
    )
    router = LLMRouter(
        settings,
        gemini_client=gemini,
        groq_client=None,
        gemini_limiter=TokenBucketRateLimiter(
            capacity=100.0, refill_per_second=100.0, clock=clock, sleep=clock.sleep
        ),
        clock=clock,
        sleep=clock.sleep,
        rng=random.Random(0),
    )

    # Call 1 hits 429 twice on gemini-3.8-flash -> enters 60s cooldown -> downgrades to flash-lite.
    resp1 = router.generate_structured(
        ModelTask.PATCH,
        system_instruction="sys",
        prompt="p1",
        schema=_Schema,
        deadline=120.0,
    )
    assert resp1.parsed.val == "ok"
    assert gemini.models == ["gemini-3.8-flash", "gemini-3.8-flash", "gemini-3.5-flash-lite"]
    assert len(clock.sleeps) == 1

    # Call 2 immediately skips gemini-3.8-flash with zero extra 429 calls or sleeps.
    resp2 = router.generate_structured(
        ModelTask.PATCH,
        system_instruction="sys",
        prompt="p2",
        schema=_Schema,
        deadline=120.0,
    )
    assert resp2.parsed.val == "ok"
    assert gemini.models == [
        "gemini-3.8-flash",
        "gemini-3.8-flash",
        "gemini-3.5-flash-lite",
        "gemini-3.5-flash-lite",
    ]
    assert len(clock.sleeps) == 1


def test_extract_failure_tail_strips_boilerplate_and_graph_runs_investigate_on_large_ws() -> None:
    noisy = (
        "=== test session starts ===\n"
        "platform darwin -- Python 3.13.7\n"
        "rootdir: /workspace\n"
        "collected 12 items\n"
        "___ test_edge ___\n"
        "E   AssertionError: expected 10 got 9\n"
        "FAILED tests/test_edge.py::test_edge - AssertionError\n"
    )
    tail = _extract_failure_tail(noisy, "")
    assert "platform darwin" not in tail
    assert "AssertionError: expected 10 got 9" in tail

    ws = {f"src/pkg_{i}.py": f"def fn_{i}(x):\n    return x + {i}\n" * 60 for i in range(6)}
    ws["src/target.py"] = "def target(x: int) -> int:\n    return x - 1\n"
    ws["tests/test_target.py"] = (
        "from src.target import target\ndef test_target():\n    assert target(5) == 6\n"
    )

    class _GraphRouter:
        def __init__(self) -> None:
            self.patch_prompt = ""

        def generate_structured(
            self,
            task: ModelTask,
            *,
            system_instruction: str,
            prompt: str,
            schema: type[TModel],
            deadline: float | None = None,
        ) -> LLMResponse[TModel]:
            del system_instruction, deadline
            if schema is InvestigationTurn:
                parsed: BaseModel = InvestigationTurn(
                    actions=[
                        InvestigationAction(
                            tool="read_file_lines",
                            args=InvestigationToolArgs(
                                path="src/target.py", start_line=1, end_line=5
                            ),
                        )
                    ]
                )
            elif task == ModelTask.TRIAGE:
                parsed = TriageResult(
                    exception_type="AssertionError",
                    error_message_snippet="assert 4 == 6",
                    failing_test_id="tests/test_target.py::test_target",
                    suspected_files=["src/target.py"],
                    summary="wrong sign",
                )
            elif task == ModelTask.PATCH:
                self.patch_prompt = prompt
                parsed = PatchProposal(
                    rationale="fix sign",
                    edits=[
                        FileEdit(
                            path="src/target.py",
                            start_line=1,
                            end_line=2,
                            search="def target(x: int) -> int:\n    return x - 1",
                            replace="def target(x: int) -> int:\n    return x + 1",
                        )
                    ],
                )
            else:
                parsed = AuditLLMOutput(approved=True, severity="LOW", findings=[])
            return LLMResponse(
                parsed=schema.model_validate(parsed.model_dump()),
                usage=LLMUsageRecord(task=task, provider="mock", model="m", attempts=1),
            )

    class _Sandbox(SandboxProvider):
        def __init__(self) -> None:
            self.calls = 0

        def is_available(self) -> bool:
            return True

        def run(
            self,
            files: Any,
            command: Any,
            *,
            timeout_seconds: Any = None,
            env: Any = None,
        ) -> ExecutionResult:
            del files, command, timeout_seconds, env
            self.calls += 1
            if self.calls == 1:
                from agent.test_reports import TestReportSummary

                return ExecutionResult(
                    command=["pytest", "-q"],
                    exit_code=1,
                    stdout=(
                        "FAILED tests/test_target.py::test_target "
                        "- AssertionError: assert 4 == 6\n"
                    ),
                    stderr="",
                    timed_out=False,
                    duration_seconds=0.05,
                    test_report=TestReportSummary(
                        format="junit_xml",
                        total=1,
                        passed=0,
                        failed=1,
                        errors=0,
                        skipped=0,
                        failed_ids=("tests.test_target::test_target",),
                    ),
                )
            from agent.test_reports import TestReportSummary

            return ExecutionResult(
                command=["pytest", "-q"],
                exit_code=0,
                stdout="1 passed\n",
                stderr="",
                timed_out=False,
                duration_seconds=0.05,
                test_report=TestReportSummary(
                    format="junit_xml",
                    total=1,
                    passed=1,
                    failed=0,
                    errors=0,
                    skipped=0,
                    passed_ids=("tests.test_target::test_target",),
                ),
            )

    events: list[tuple[str, dict[str, Any]]] = []
    router = _GraphRouter()
    result = run_remediation(
        report=FailureReport(
            fixture_id="large_ws",
            raw_trace="FAILED tests/test_target.py::test_target - AssertionError: assert 4 == 6\n",
        ),
        workspace_files=ws,
        router=router,
        sandbox=_Sandbox(),
        on_event=lambda ev, payload: events.append((ev, payload)),
    )
    assert result.status == RunStatus.READY_FOR_PR
    assert result.steps == 8
    assert "## Failing Test Context (READ-ONLY)" in router.patch_prompt
    assert "FILE: src/target.py (lines 1-2)" in router.patch_prompt
    assert any(
        ev == "node.completed"
        and payload.get("node") == "investigate"
        and not payload.get("skipped")
        for ev, payload in events
    )


def test_extract_failing_test_context_node_builtin_test_runner() -> None:
    ws = {
        "tests/math.test.js": (
            "import test from 'node:test';\n"
            "import assert from 'node:assert/strict';\n"
            "test('passes fine', () => {\n"
            "  assert.equal(1, 1);\n"
            "});\n"
            "test('handles negative input', () => {\n"
            "  const out = -1;\n"
            "  assert.equal(out, 0);\n"
            "});\n"
        )
    }
    trace = (
        "✖ handles negative input (1.2ms)\n"
        "  AssertionError [ERR_ASSERTION]: -1 !== 0\n"
        "    at TestContext.<anonymous> (/workspace/tests/math.test.js:8:10)\n"
    )
    ctx = extract_failing_test_context(trace, ws, language="node")
    assert "[READ-ONLY TEST FILE — DO NOT EDIT]" in ctx
    assert "6 | test('handles negative input', () => {" in ctx
    assert "8 |   assert.equal(out, 0);" in ctx
    assert "passes fine" not in ctx
