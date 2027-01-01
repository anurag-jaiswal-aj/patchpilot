from __future__ import annotations

from pathlib import Path

import pytest

from agent.workspace import capture_failure_trace, load_workspace
from sandbox.base import ExecutionResult, SandboxProvider


class _StaticSandbox(SandboxProvider):
    def __init__(self, result: ExecutionResult) -> None:
        self._result = result
        self.commands: list[list[str]] = []

    def is_available(self) -> bool:
        return True

    def run(
        self,
        files: object,
        command: object,
        *,
        timeout_seconds: int | None = None,
        env: object = None,
    ) -> ExecutionResult:
        del files, timeout_seconds, env
        assert isinstance(command, (list, tuple))
        self.commands.append([str(part) for part in command])
        return self._result


def test_load_workspace_excludes_noise_secrets_binary_symlinks_and_large_files(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text("def test_add() -> None:\n    assert True\n")
    (tmp_path / ".patchpilot.yml").write_text("max_retries: 2\n")
    (tmp_path / ".env").write_text("GEMINI_API_KEY=should_never_load\n")
    (tmp_path / ".env.local").write_text("SECRET=should_never_load\n")
    (tmp_path / "image.bin").write_bytes(b"\x89PNG\x00\x01\x02\x03")
    (tmp_path / "big.txt").write_text("a" * 300_000)

    for ignored in (".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"):
        d = tmp_path / ignored
        d.mkdir()
        (d / "ignored.py").write_text("x = 1\n")

    external = tmp_path.parent / f"{tmp_path.name}_external.txt"
    external.write_text("outside secret")
    try:
        (tmp_path / "escape_link.txt").symlink_to(external)
    except OSError:
        pytest.skip("Symlinks not supported in this environment")

    try:
        ws = load_workspace(tmp_path)
    finally:
        external.unlink(missing_ok=True)

    assert sorted(ws.files) == [".patchpilot.yml", "src/app.py", "tests/test_app.py"]
    assert ws.truncated is False
    assert ws.skipped_count >= 5
    assert any("big.txt" in w for w in ws.warnings)


def test_load_workspace_prioritizes_policy_files_under_max_files_cap(tmp_path: Path) -> None:
    (tmp_path / ".patchpilot.yaml").write_text("strict_audit: true\n")
    for idx in range(5):
        (tmp_path / f"mod_{idx}.py").write_text(f"VAL = {idx}\n")

    ws = load_workspace(tmp_path, max_files=2)
    assert ws.truncated is True
    assert ".patchpilot.yaml" in ws.files
    assert len(ws.files) == 3  # 1 policy file + 2 capped source files
    assert "mod_0.py" in ws.files
    assert "mod_1.py" in ws.files
    assert "mod_2.py" not in ws.files


def test_capture_failure_trace_handles_pass_and_failure() -> None:
    passing_sb = _StaticSandbox(
        ExecutionResult(
            command=["pytest", "-q"],
            exit_code=0,
            stdout="3 passed in 0.01s\n",
            stderr="",
            timed_out=False,
            duration_seconds=0.05,
        )
    )
    trace_ok, res_ok = capture_failure_trace({"a.py": ""}, ["pytest", "-q"], passing_sb)
    assert trace_ok is None
    assert res_ok.exit_code == 0

    failing_sb = _StaticSandbox(
        ExecutionResult(
            command=["pytest", "-q", "-k", "billing"],
            exit_code=1,
            stdout="FAILED tests/test_billing.py::test_total - AssertionError\n",
            stderr="stderr note",
            timed_out=False,
            duration_seconds=0.1,
        )
    )
    trace_fail, res_fail = capture_failure_trace(
        {"a.py": ""}, ["pytest", "-q", "-k", "billing"], failing_sb
    )
    assert trace_fail is not None
    assert "AssertionError" in trace_fail
    assert "stderr note" in trace_fail
    assert res_fail.exit_code == 1
    assert failing_sb.commands == [["pytest", "-q", "-k", "billing"]]
