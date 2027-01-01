from __future__ import annotations

import pytest

from agent.graph import run_remediation
from agent.languages import get_language_adapter
from agent.patcher import AnchoredFileEdit, PatchApplyError, apply_anchored_edits
from agent.policy import RepoPolicy
from agent.router import LLMResponse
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
                return ExecutionResult(
                    command=["pytest", "-q"],
                    exit_code=1,
                    stdout="FAILED tests/test_app.py::test_val - AssertionError: assert 1 == 2\n",
                    stderr="",
                    timed_out=False,
                    duration_seconds=0.05,
                )
            return ExecutionResult(
                command=["pytest", "-q"],
                exit_code=0,
                stdout="1 passed\n",
                stderr="",
                timed_out=False,
                duration_seconds=0.05,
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
