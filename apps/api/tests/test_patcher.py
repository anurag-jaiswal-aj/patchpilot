from __future__ import annotations

import pytest

from agent.graph import _format_patch_prompt, run_remediation
from agent.languages import get_language_adapter
from agent.patcher import (
    AnchoredFileEdit,
    PatchApplyError,
    apply_anchored_edits,
    apply_anchored_edits_with_stats,
)
from agent.policy import RepoPolicy
from agent.router import LLMResponse
from agent.schemas import (
    AuditLLMOutput,
    FailureReport,
    FileEdit,
    LLMUsageRecord,
    ModelTask,
    PatchProposal,
    ReproductionResult,
    RetrievedFile,
    RunStatus,
    TriageResult,
)
from retrieval.chunker import chunk_workspace
from retrieval.hybrid import HybridCodeRetriever, reciprocal_rank_fusion
from retrieval.import_graph import extract_traceback_locations, resolve_local_imports
from sandbox.base import ExecutionResult, SandboxProvider


def test_apply_anchored_edits_single_and_multifile_atomic() -> None:
    ws = {
        "src/pricing.py": (
            "from src.currency import round_cents\n"
            "\n"
            "def total(sub: int, disc: int) -> int:\n"
            "    taxed = sub + 1\n"
            "    return taxed - disc\n"
        ),
        "src/currency.py": (
            "def round_cents(tenths: int) -> int:\n"
            "    return tenths // 10\n"
        ),
        "tests/test_pricing.py": "def test_t(): assert True\n",
        ".patchpilot.yml": "max_files_touched: 2\n",
    }
    adapter = get_language_adapter("python")
    policy = RepoPolicy(forbidden_paths=["src/forbidden/**"])

    patched, diff = apply_anchored_edits(
        ws,
        [
            AnchoredFileEdit(
                path="src/pricing.py",
                search=(
                    "def total(sub: int, disc: int) -> int:\n"
                    "    taxed = sub + 1\n"
                    "    return taxed - disc\n"
                ),
                replace=(
                    "def total(sub: int, disc: int) -> int:\n"
                    "    net = sub - disc\n"
                    "    return net + 1\n"
                ),
            ),
            AnchoredFileEdit(
                path="src/currency.py",
                search="def round_cents(tenths: int) -> int:\n    return tenths // 10\n",
                replace="def round_cents(tenths: int) -> int:\n    return (tenths + 5) // 10\n",
            ),
        ],
        adapter,
        policy,
    )
    assert "net = sub - disc" in patched["src/pricing.py"]
    assert "(tenths + 5) // 10" in patched["src/currency.py"]
    assert "--- a/src/pricing.py" in diff
    assert "--- a/src/currency.py" in diff

    # Zero-match -> retryable PatchApplyError.
    with pytest.raises(PatchApplyError, match="not found") as exc_zero:
        apply_anchored_edits(
            ws,
            [AnchoredFileEdit(path="src/currency.py", search="nonexistent", replace="x")],
            adapter,
            policy,
        )
    assert exc_zero.value.retryable is True

    # Ambiguous multi-match -> retryable PatchApplyError.
    dup_ws = {"src/dup.py": "a = 1\nb = 2\na = 1\n"}
    with pytest.raises(PatchApplyError, match="matched 2 locations") as exc_multi:
        apply_anchored_edits(
            dup_ws,
            [AnchoredFileEdit(path="src/dup.py", search="a = 1", replace="a = 2")],
            adapter,
            policy,
        )
    assert exc_multi.value.retryable is True

    # Atomic rollback: valid edit + blocked test file edit rejects ENTIRE proposal.
    with pytest.raises(PatchApplyError, match="test file") as exc_tamper:
        apply_anchored_edits(
            ws,
            [
                AnchoredFileEdit(path="src/currency.py", search="tenths // 10", replace="0"),
                AnchoredFileEdit(
                    path="tests/test_pricing.py", search="assert True", replace="assert False"
                ),
            ],
            adapter,
            policy,
        )
    assert exc_tamper.value.retryable is False
    # Original workspace unchanged.
    assert "tenths // 10" in ws["src/currency.py"]


def test_graph_retries_on_retryable_anchor_mismatch_and_self_corrects() -> None:
    ws = {
        "src/app.py": "def val():\n    return 1\n",
        "tests/test_app.py": "from src.app import val\ndef test_val():\n    assert val() == 2\n",
    }
    report = FailureReport(
        fixture_id="anchor_retry",
        raw_trace="FAILED tests/test_app.py::test_val - AssertionError: assert 1 == 2\n",
    )

    class _AnchorRetryRouter:
        def __init__(self) -> None:
            self.patch_calls = 0
            self.seen_retry_error = False

        def generate_structured(
            self,
            task: ModelTask,
            *,
            system_instruction: str,
            prompt: str,
            schema: type,
            deadline: float | None = None,
        ) -> LLMResponse:
            del system_instruction, schema, deadline
            if task == ModelTask.TRIAGE:
                parsed = TriageResult(
                    exception_type="AssertionError",
                    error_message_snippet="assert 1 == 2",
                    failing_test_id="tests/test_app.py::test_val",
                    suspected_files=["src/app.py"],
                    summary="returns 1 instead of 2",
                )
            elif task == ModelTask.PATCH:
                self.patch_calls += 1
                if self.patch_calls == 1:
                    parsed = PatchProposal(
                        rationale="Bad anchor first",
                        edits=[
                            FileEdit(path="src/app.py", search="return 999", replace="return 2")
                        ],
                    )
                else:
                    self.seen_retry_error = "Search anchor not found" in prompt
                    parsed = PatchProposal(
                        rationale="Corrected anchor",
                        edits=[
                            FileEdit(
                                path="src/app.py",
                                search="def val():\n    return 1",
                                replace="def val():\n    return 2",
                            )
                        ],
                    )
            else:
                parsed = AuditLLMOutput(approved=True, severity="LOW", findings=[])
            return LLMResponse(
                parsed=parsed,
                usage=LLMUsageRecord(task=task, provider="mock", model="mock", attempts=1),
            )

    class _SeqSandbox(SandboxProvider):
        def __init__(self) -> None:
            self._calls = 0

        def is_available(self) -> bool:
            return True

        def run(self, files, command, *, timeout_seconds=None, env=None) -> ExecutionResult:
            del files, command, timeout_seconds, env
            self._calls += 1
            if self._calls == 1:
                from agent.test_reports import TestReportSummary

                return ExecutionResult(
                    command=["pytest", "-q"],
                    exit_code=1,
                    stdout="FAILED tests/test_app.py::test_val - AssertionError: assert 1 == 2\n",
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
                        failed_ids=("tests.test_app::test_val",),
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
                    passed_ids=("tests.test_app::test_val",),
                ),
            )

    router = _AnchorRetryRouter()
    res = run_remediation(
        report=report,
        workspace_files=ws,
        router=router,
        sandbox=_SeqSandbox(),
    )
    assert res.status == RunStatus.READY_FOR_PR
    assert router.patch_calls == 2
    assert router.seen_retry_error is True


def test_traceback_pinned_and_import_graph_retrieval_python_and_ts() -> None:
    py_ws = {
        "src/orders/pricing.py": (
            "from src.orders.currency import apply_tax_cents\n"
            "def compute_order_total(x: int) -> int:\n"
            "    return apply_tax_cents(x)\n"
        ),
        "src/orders/currency.py": (
            "def apply_tax_cents(x: int) -> int:\n"
            "    return x + 1\n"
        ),
        "src/unrelated/noise.py": "def noop():\n    return 0\n" * 5,
        "tests/test_orders.py": "def test_o(): assert False\n",
    }
    py_trace = (
        '  File "/workspace/tests/test_orders.py", line 1, in test_o\n'
        '  File "/workspace/src/orders/pricing.py", line 3, in compute_order_total\n'
        '  File "/usr/lib/python3.13/json/__init__.py", line 10, in loads\n'
        "AssertionError: mismatch\n"
    )
    tb_locs = extract_traceback_locations(py_trace, py_ws, "python")
    assert tb_locs == [("src/orders/pricing.py", 3)]

    py_imports = resolve_local_imports(
        "src/orders/pricing.py", py_ws["src/orders/pricing.py"], py_ws, "python"
    )
    assert py_imports == ["src/orders/currency.py"]

    triage = TriageResult(
        exception_type="AssertionError",
        error_message_snippet="mismatch",
        failing_test_id="tests/test_orders.py::test_o",
        suspected_files=[],
        summary="order mismatch",
    )
    chunks = chunk_workspace("r", py_ws)
    ranked = reciprocal_rank_fusion(
        vector_chunks=[],
        lexical_chunks=chunks,
        triage=triage,
        workspace_files=py_ws,
        raw_trace=py_trace,
        language="python",
    )
    assert ranked[0].chunk.file_path == "src/orders/pricing.py"
    assert ranked[0].traceback_pinned is True
    assert any(
        item.chunk.file_path == "src/orders/currency.py" and item.import_hop for item in ranked
    )

    retriever = HybridCodeRetriever(top_k_files=2)
    files, _diag = retriever.retrieve("r", py_ws, py_trace, triage)
    assert [f.path for f in files] == ["src/orders/pricing.py", "src/orders/currency.py"]

    # TypeScript / Node trace + relative ESM .js -> .ts import resolution.
    ts_ws = {
        "src/orders/pricing.ts": (
            'import { applyTax } from "./currency.js";\n'
            "export function total(n: number) { return applyTax(n); }\n"
        ),
        "src/orders/currency.ts": "export function applyTax(n: number) { return n + 1; }\n",
        "tests/orders.test.ts": "it('x', () => {})\n",
    }
    ts_trace = (
        "    at total (/vercel/sandbox/src/orders/pricing.ts:2:42)\n"
        "    at /vercel/sandbox/tests/orders.test.ts:5:10\n"
    )
    assert extract_traceback_locations(ts_trace, ts_ws, "node") == [("src/orders/pricing.ts", 2)]
    assert resolve_local_imports(
        "src/orders/pricing.ts", ts_ws["src/orders/pricing.ts"], ts_ws, "node"
    ) == ["src/orders/currency.ts"]


def test_tier2_trailing_whitespace_and_crlf_tolerance() -> None:
    ws = {
        "src/calc.py": (
            "def compute(x: int) -> int:  \r\n"
            "    if x < 0:\t\r\n"
            "        return 0\r\n"
            "    return x + 1\r\n"
        )
    }
    adapter = get_language_adapter("python")
    policy = RepoPolicy()

    patched, diff, tiers = apply_anchored_edits_with_stats(
        ws,
        [
            AnchoredFileEdit(
                path="src/calc.py",
                search="def compute(x: int) -> int:\n    if x < 0:\n        return 0",
                replace="def compute(x: int) -> int:\n    if x <= 0:\n        return 0",
            )
        ],
        adapter,
        policy,
    )
    assert tiers == {"rstrip_newline": 1}
    assert patched["src/calc.py"] == (
        "def compute(x: int) -> int:\r\n"
        "    if x <= 0:\r\n"
        "        return 0\r\n"
        "    return x + 1\r\n"
    )
    assert "-    if x < 0:" in diff
    assert "+    if x <= 0:" in diff


def test_tier3_indentation_shift_and_nested_reindentation() -> None:
    ws = {
        "src/handler.py": (
            "class Handler:\n"
            "    def process(self, items: list[int]) -> int:\n"
            "        total = 0\n"
            "        if items:\n"
            "            for item in items:\n"
            "                total += item\n"
            "\n"
            "            return total\n"
            "        return -1\n"
        )
    }
    adapter = get_language_adapter("python")
    policy = RepoPolicy()

    patched, _diff, tiers = apply_anchored_edits_with_stats(
        ws,
        [
            AnchoredFileEdit(
                path="src/handler.py",
                search=(
                    "if items:\n"
                    "    for item in items:\n"
                    "        total += item\n"
                    "    \n"
                    "    return total\n"
                ),
                replace=(
                    "if items:\n"
                    "    for item in items:\n"
                    "        if item > 0:\n"
                    "            total += item\n"
                    "\n"
                    "    return total\n"
                ),
            )
        ],
        adapter,
        policy,
    )
    assert tiers == {"dedent_indent": 1}
    expected = (
        "class Handler:\n"
        "    def process(self, items: list[int]) -> int:\n"
        "        total = 0\n"
        "        if items:\n"
        "            for item in items:\n"
        "                if item > 0:\n"
        "                    total += item\n"
        "\n"
        "            return total\n"
        "        return -1\n"
    )
    assert patched["src/handler.py"] == expected


def test_tier2_and_tier3_reject_ambiguous_matches_with_line_numbers() -> None:
    adapter = get_language_adapter("python")
    policy = RepoPolicy()

    # Tier 2 ambiguity: trailing whitespace differs, two identical normalized windows at L2 & L6.
    ws_t2 = {
        "src/dup2.py": (
            "def f():\n"
            "    if cond:  \n"
            "        return 1\n"
            "    x = 0\n"
            "    y = 0\n"
            "    if cond:\t\n"
            "        return 1\n"
        )
    }
    with pytest.raises(PatchApplyError) as exc_t2:
        apply_anchored_edits_with_stats(
            ws_t2,
            [
                AnchoredFileEdit(
                    path="src/dup2.py",
                    search="    if cond:\n        return 1",
                    replace="    if cond:\n        return 2",
                )
            ],
            adapter,
            policy,
        )
    assert exc_t2.value.retryable is True
    msg_t2 = str(exc_t2.value)
    assert "matched 2 locations" in msg_t2
    assert "L2" in msg_t2 and "L6" in msg_t2

    # Tier 3 ambiguity: same relative structure at different base indents (L2 and L6).
    ws_t3 = {
        "src/dup3.py": (
            "def f():\n"
            "    if cond:\n"
            "        return 1\n"
            "    else:\n"
            "        while True:\n"
            "            if cond:\n"
            "                return 1\n"
        )
    }
    with pytest.raises(PatchApplyError) as exc_t3:
        apply_anchored_edits_with_stats(
            ws_t3,
            [
                AnchoredFileEdit(
                    path="src/dup3.py",
                    search="  if cond:\n      return 1",
                    replace="  if cond:\n      return 2",
                )
            ],
            adapter,
            policy,
        )
    assert exc_t3.value.retryable is True
    msg_t3 = str(exc_t3.value)
    assert "matched 2 locations" in msg_t3
    assert "L2" in msg_t3 and "L6" in msg_t3


def test_strip_line_number_prefixes_search_and_replace() -> None:
    ws = {
        "src/math_ops.py": (
            "def add(a: int, b: int) -> int:\n"
            "    return a - b\n"
        )
    }
    adapter = get_language_adapter("python")
    policy = RepoPolicy()

    patched, _diff, tiers = apply_anchored_edits_with_stats(
        ws,
        [
            AnchoredFileEdit(
                path="src/math_ops.py",
                search="1 | def add(a: int, b: int) -> int:\n2 |     return a - b",
                replace="1 | def add(a: int, b: int) -> int:\n2 |     return a + b",
            )
        ],
        adapter,
        policy,
    )
    assert tiers == {"exact": 1}
    assert patched["src/math_ops.py"] == "def add(a: int, b: int) -> int:\n    return a + b\n"

    # Also handles L142: style copied into search/replace + indentation shift.
    ws_indent = {
        "src/nested.py": (
            "class C:\n"
            "    def get(self) -> int:\n"
            "        return 0\n"
        )
    }
    patched_l, _diff_l, tiers_l = apply_anchored_edits_with_stats(
        ws_indent,
        [
            AnchoredFileEdit(
                path="src/nested.py",
                search="L2: def get(self) -> int:\nL3:     return 0",
                replace="L2: def get(self) -> int:\nL3:     return 42",
            )
        ],
        adapter,
        policy,
    )
    assert tiers_l == {"dedent_indent": 1}
    assert "        return 42\n" in patched_l["src/nested.py"]


def test_zero_match_includes_14_line_nearest_snippet_excerpt() -> None:
    lines = [f"def fn_{i}():\n    return {i}\n" for i in range(25)]
    target = (
        "".join(lines[:12])
        + "def parse_marker(value: str) -> str:\n"
        + "    cleaned = value.strip()\n"
        + "    return cleaned.lower()\n"
        + "".join(lines[12:])
    )
    ws = {"src/markers.py": target}
    adapter = get_language_adapter("python")
    policy = RepoPolicy()

    with pytest.raises(PatchApplyError) as exc:
        apply_anchored_edits_with_stats(
            ws,
            [
                AnchoredFileEdit(
                    path="src/markers.py",
                    search=(
                        "def parse_marker(value: str) -> str:\n"
                        "    cleaned = value.upper()\n"
                        "    return cleaned.strip()"
                    ),
                    replace="def parse_marker(value: str) -> str:\n    return value",
                )
            ],
            adapter,
            policy,
        )
    assert exc.value.retryable is True
    msg = str(exc.value)
    assert "Nearest snippet in src/markers.py (L" in msg
    assert "def parse_marker(value: str) -> str:" in msg
    excerpt_lines = msg.split("Nearest snippet in src/markers.py", 1)[1].splitlines()[1:]
    assert len(excerpt_lines) == 14


def test_nonexistent_path_suggests_top_8_source_files() -> None:
    ws = {
        "src/packaging/dependency_groups.py": "def resolve(): pass\n",
        "src/packaging/requirements.py": "pass\n",
        "src/packaging/markers.py": "pass\n",
        "src/packaging/specifiers.py": "pass\n",
        "src/packaging/version.py": "pass\n",
        "src/packaging/tags.py": "pass\n",
        "src/packaging/utils.py": "pass\n",
        "src/packaging/metadata.py": "pass\n",
        "src/packaging/licenses.py": "pass\n",
        "tests/test_dependency_groups.py": "def test_d(): pass\n",
        ".patchpilot.yml": "max_files_touched: 3\n",
    }
    adapter = get_language_adapter("python")
    policy = RepoPolicy()

    with pytest.raises(PatchApplyError) as exc:
        apply_anchored_edits_with_stats(
            ws,
            [
                AnchoredFileEdit(
                    path="src/pip/_internal/models/dependency_groups.py",
                    search="def resolve(): pass",
                    replace="def resolve(): return []",
                )
            ],
            adapter,
            policy,
        )
    assert exc.value.retryable is True
    msg = str(exc.value)
    assert "Closest existing source files in workspace:" in msg
    suggested = [line[2:] for line in msg.splitlines() if line.startswith("- ")]
    assert len(suggested) == 8
    assert suggested[0] == "src/packaging/dependency_groups.py"
    assert "tests/test_dependency_groups.py" not in suggested
    assert ".patchpilot.yml" not in suggested


def test_atomic_rollback_across_all_tiers_and_forbidden_paths() -> None:
    ws = {
        "src/a.py": "def a():\r\n    return 1  \r\n",
        "src/b.py": "class B:\n    def b(self):\n        return 1\n",
        "src/secret.py": "KEY = 'x'\n",
    }
    snapshot = dict(ws)
    adapter = get_language_adapter("python")
    policy = RepoPolicy(forbidden_paths=["src/secret.py"])

    with pytest.raises(PatchApplyError, match="forbidden path") as exc:
        apply_anchored_edits_with_stats(
            ws,
            [
                # Would match Tier 2
                AnchoredFileEdit(
                    path="src/a.py",
                    search="def a():\n    return 1",
                    replace="def a():\n    return 2",
                ),
                # Would match Tier 3
                AnchoredFileEdit(
                    path="src/b.py",
                    search="def b(self):\n    return 1",
                    replace="def b(self):\n    return 2",
                ),
                # Forbidden
                AnchoredFileEdit(
                    path="src/secret.py",
                    search="KEY = 'x'",
                    replace="KEY = 'y'",
                ),
            ],
            adapter,
            policy,
        )
    assert exc.value.retryable is False
    assert ws == snapshot


def test_patch_prompt_renders_numbered_file_headers_and_anchor_rules() -> None:
    prompt = _format_patch_prompt(
        FailureReport(fixture_id="f", raw_trace="AssertionError"),
        TriageResult(
            exception_type="AssertionError",
            error_message_snippet="boom",
            failing_test_id="tests/test_x.py::test_x",
            suspected_files=["src/core.py"],
            summary="bad value",
        ),
        ReproductionResult(
            reproduced=True,
            exit_code=1,
            matched_exception=True,
            matched_test_id=True,
            stdout="FAILED",
            stderr="",
            timed_out=False,
            reason="ok",
        ),
        [
            RetrievedFile(
                path="src/core.py",
                content=(
                    "# --- lines 140-142 of 500 ---\n"
                    "def run():\n"
                    "    x = 1\n"
                    "    return x\n"
                    "# ... [omitted lines] ...\n"
                    "# --- lines 220-221 of 500 ---\n"
                    "def stop():\n"
                    "    return 0\n"
                ),
                score=0.9,
                matched_symbols=["run:140-142"],
            )
        ],
        [],
        language="python",
    )
    assert "FILE: src/core.py (lines 140-142)" in prompt
    assert "140 | def run():" in prompt
    assert "142 |     return x" in prompt
    assert "FILE: src/core.py (lines 220-221)" in prompt
    assert "220 | def stop():" in prompt
    assert "3-8 distinctive lines" in prompt
    assert "omit line-number prefixes" in prompt
    assert "start_line" in prompt


def test_scoped_line_hint_disambiguates_duplicate_blocks_and_falls_back() -> None:
    filler = "".join(f"x_{i} = {i}\n" for i in range(60))
    block = "    if self.multiple:\n        return list(value)\n"
    ws = {
        "src/click/core.py": (
            "def first(self, value):\n"
            + block
            + filler
            + "def second(self, value):\n"
            + block
        ),
        "tests/test_core.py": "def test_c(): assert True\n",
    }
    adapter = get_language_adapter("python")
    policy = RepoPolicy()

    # Without start_line, identical block is ambiguous (rejected).
    with pytest.raises(PatchApplyError, match="matched 2 locations"):
        apply_anchored_edits_with_stats(
            ws,
            [
                AnchoredFileEdit(
                    path="src/click/core.py",
                    search=block.rstrip("\n"),
                    replace="    if self.multiple:\n        return tuple(value)",
                )
            ],
            adapter,
            policy,
        )

    # With start_line pointing near the second block (L64-L65), applies cleanly!
    patched, _diff, tiers = apply_anchored_edits_with_stats(
        ws,
        [
            AnchoredFileEdit(
                path="src/click/core.py",
                start_line=64,
                end_line=65,
                search=block.rstrip("\n"),
                replace="    if self.multiple:\n        return tuple(value)",
            )
        ],
        adapter,
        policy,
    )
    assert tiers == {"scoped_exact": 1}
    assert "return list(value)" in patched["src/click/core.py"]
    assert "return tuple(value)" in patched["src/click/core.py"]
    assert patched["src/click/core.py"].endswith("return tuple(value)\n")

    # Off-by->20-lines hint falls back cleanly to full-file unique match.
    unique_ws = {
        "src/mod.py": (
            "".join(f"a_{i} = {i}\n" for i in range(50))
            + "def target(n: int) -> int:\n"
            + "    return n - 1\n"
        )
    }
    patched_fb, _diff_fb, tiers_fb = apply_anchored_edits_with_stats(
        unique_ws,
        [
            AnchoredFileEdit(
                path="src/mod.py",
                start_line=5,
                end_line=6,
                search="def target(n: int) -> int:\n    return n - 1",
                replace="def target(n: int) -> int:\n    return n + 1",
            )
        ],
        adapter,
        policy,
    )
    assert tiers_fb == {"exact": 1}
    assert "return n + 1" in patched_fb["src/mod.py"]

    # Zero match with start_line includes BOTH nearest-snippet and lines around start_line.
    with pytest.raises(PatchApplyError) as exc_miss:
        apply_anchored_edits_with_stats(
            unique_ws,
            [
                AnchoredFileEdit(
                    path="src/mod.py",
                    start_line=5,
                    end_line=8,
                    search="def does_not_exist():\n    return 999",
                    replace="def does_not_exist():\n    return 1",
                )
            ],
            adapter,
            policy,
        )
    assert "Lines around requested start_line L5" in str(exc_miss.value)

    # Tamper guard still rejects test files even when start_line/end_line are supplied.
    with pytest.raises(PatchApplyError, match="test file") as exc_test:
        apply_anchored_edits_with_stats(
            ws,
            [
                AnchoredFileEdit(
                    path="tests/test_core.py",
                    start_line=1,
                    end_line=1,
                    search="assert True",
                    replace="assert False",
                )
            ],
            adapter,
            policy,
        )
    assert exc_test.value.retryable is False


def test_edit_alias_normalization_and_schema_retry_hint() -> None:
    ws = {"src/app.py": "def run():\n    return 1\n"}
    adapter = get_language_adapter("python")
    policy = RepoPolicy()

    edit_code = AnchoredFileEdit.model_validate(
        {
            "path": "src/app.py",
            "old_code": "def run():\n    return 1",
            "new_code": "def run():\n    return 2",
        }
    )
    patched, _diff, tiers = apply_anchored_edits_with_stats(ws, [edit_code], adapter, policy)
    assert tiers == {"exact": 1}
    assert "return 2" in patched["src/app.py"]

    edit_str = FileEdit.model_validate(
        {
            "path": "src/app.py",
            "old_str": "return 1",
            "new_str": "return 3",
        }
    )
    patched2, _diff2, _t2 = apply_anchored_edits_with_stats(ws, [edit_str], adapter, policy)
    assert "return 3" in patched2["src/app.py"]

    edit_before_after = FileEdit.model_validate(
        {
            "path": "src/app.py",
            "before": "return 1",
            "after": "return 4",
        }
    )
    patched3, _diff3, _t3 = apply_anchored_edits_with_stats(
        ws, [edit_before_after], adapter, policy
    )
    assert "return 4" in patched3["src/app.py"]

    with pytest.raises(PatchApplyError) as exc_empty:
        apply_anchored_edits_with_stats(ws, [FileEdit(path="src/app.py")], adapter, policy)
    msg = str(exc_empty.value)
    assert exc_empty.value.retryable is True
    assert "Example valid edit JSON:" in msg
    assert '"start_line": 120' in msg
    assert '"search":' in msg and '"replace":' in msg
