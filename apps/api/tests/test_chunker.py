from __future__ import annotations

from retrieval.chunker import chunk_file, chunk_workspace


def test_chunk_python_extracts_module_header_functions_and_classes() -> None:
    source = '''"""Module doc."""
import math

CONSTANT = 10


def helper(x: int) -> int:
    return x + CONSTANT


async def async_fetch(item_id: str) -> str:
    return item_id


class Calculator:
    def add(self, a: int, b: int) -> int:
        return a + b
'''
    chunks = chunk_file("repo", "pkg/calc.py", source)
    names = [c.symbol_name for c in chunks]
    assert names == ["<module>", "helper", "async_fetch", "Calculator"]
    assert chunks[0].chunk_kind == "module"
    assert chunks[1].chunk_kind == "function"
    assert "helper" in chunks[1].search_text
    assert chunks[1].start_line == 7
    assert chunks[1].end_line == 8


def test_chunk_python_splits_oversized_class_by_method() -> None:
    methods = "\n".join(
        f"    def method_{i}(self) -> int:\n        return {i}\n" for i in range(6)
    )
    source = f"class BigService:\n    version = 1\n\n{methods}"
    chunks = chunk_file("repo", "svc.py", source, max_class_lines=5)
    names = [c.symbol_name for c in chunks]
    assert "BigService" in names
    assert "BigService.method_0" in names
    assert "BigService.method_5" in names


def test_chunk_python_falls_back_to_windows_on_syntax_error() -> None:
    broken = "def oops(:\n    pass\n"
    chunks = chunk_file("repo", "broken.py", broken)
    assert len(chunks) == 1
    assert chunks[0].chunk_kind == "window"
    assert chunks[0].symbol_name == "window_1"


def test_chunk_non_python_uses_sliding_windows() -> None:
    lines = "\n".join(f"line_{i} = {i}" for i in range(100)) + "\n"
    chunks = chunk_file("repo", "config.toml", lines, window_lines=40, overlap_lines=10)
    assert len(chunks) == 3
    assert chunks[0].start_line == 1
    assert chunks[0].end_line == 40
    assert chunks[1].start_line == 31


def test_chunk_hash_is_deterministic_and_sensitive_to_changes() -> None:
    a = chunk_workspace("r", {"a.py": "def f():\n    return 1\n"})
    b = chunk_workspace("r", {"a.py": "def f():\n    return 1\n"})
    c = chunk_workspace("r", {"a.py": "def f():\n    return 2\n"})
    assert a[0].content_hash == b[0].content_hash
    assert a[0].content_hash != c[0].content_hash
