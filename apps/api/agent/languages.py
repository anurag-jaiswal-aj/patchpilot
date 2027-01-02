from __future__ import annotations

import contextlib
import importlib.metadata
import json
import re
import shlex
import sys
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Literal

from agent.policy import is_policy_file, normalize_policy_path
from agent.schemas import FailureReport, TriageResult

LanguageId = Literal["python", "node"]

JS_TS_EXTENSIONS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
SOURCE_EXTENSIONS = frozenset({".py", *JS_TS_EXTENSIONS})

_NODE_TEST_SUFFIXES = (
    ".test.ts",
    ".spec.ts",
    ".test.tsx",
    ".spec.tsx",
    ".test.js",
    ".spec.js",
    ".test.jsx",
    ".spec.jsx",
    ".test.mjs",
    ".spec.mjs",
    ".test.cjs",
    ".spec.cjs",
)

_NODE_PROTECTED_FILENAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "tsconfig.json",
    }
)

_NODE_PROTECTED_PREFIXES = (
    "tsconfig.",
    "vitest.config.",
    "jest.config.",
)

_PY_FAILED_LINE_RE = re.compile(r"^\s*(?:FAILED|ERROR)\s+(\S+)", re.MULTILINE)
_PY_TRACEBACK_FRAME_RE = re.compile(r'File "([^"]+)", line \d+, in ([^\s:]+)')
_PY_EXCEPTION_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception)):?\s*(.*)$")

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")
_NODE_FAIL_FILE_RE = re.compile(r"^\s*FAIL\s+(\S+)", re.MULTILINE)
_NODE_CROSS_TEST_RE = re.compile(r"^\s*[×✕]\s+(.+?)\s*$", re.MULTILINE)
_NODE_DOT_TEST_RE = re.compile(r"^\s*●\s+(.+?)\s*$", re.MULTILINE)
_NODE_TAP_CROSS_RE = re.compile(
    r"^\s*✖\s+(?!failing tests?:)(.+?)(?:\s+\(\d+(?:\.\d+)?ms\))?\s*$", re.MULTILINE
)
_NODE_TAP_NOT_OK_RE = re.compile(r"^\s*not ok\s+\d+\s*-\s*(.+?)\s*$", re.MULTILINE)
_NODE_V8_FRAME_RE = re.compile(
    r"at\s+(?:.+?\s+\()?([^()\s]+?\.(?:[cm]?[jt]sx?)):(\d+):(\d+)\)?"
)
_NODE_ERROR_RE = re.compile(
    r"\b(AssertionError|JestAssertionError|ERR_ASSERTION|TypeError|ReferenceError|"
    r"RangeError|SyntaxError|Error)\b"
)
_SHELL_META_CHARS = frozenset({";", "|", "&", "`", "$", "<", ">", "\n", "\r", "\x00"})
_NODE_TEST_FLAGS_DISALLOWED = frozenset(
    {"-e", "--eval", "-p", "--print", "-r", "--require", "--loader", "--import"}
)
_NODE_BIN_PATHS = frozenset({"./node_modules/.bin/vitest", "./node_modules/.bin/jest"})
_SAFE_PYTEST_BOOL_FLAGS = frozenset(
    {
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "-x",
        "--exitfirst",
        "-ra",
        "-s",
        "--no-header",
        "--disable-warnings",
        "--strict-markers",
    }
)
_SAFE_TB_MODES = frozenset({"short", "line", "auto", "no", "long"})
_NODE_SAFE_FLAGS = frozenset(
    {
        "run",
        "--ci",
        "--no-install",
        "--runInBand",
        "--silent",
        "--verbose",
        "--bail",
        "--no-coverage",
    }
)


def _check_safe_test_path(raw: str) -> None:
    if not raw or "\x00" in raw or "\\" in raw or raw.startswith("/"):
        raise ValueError(f"Unsafe test path in test_command: {raw!r}")
    parts = PurePosixPath(raw).parts
    if any(part in ("..", "") for part in parts):
        raise ValueError(f"Unsafe test path in test_command: {raw!r}")


def _check_safe_ignore_path(raw: str) -> None:
    if not raw or any(ch.isspace() for ch in raw) or raw.startswith("~"):
        raise ValueError(f"Unsafe pytest --ignore path: {raw!r}")
    if any(ch in _SHELL_META_CHARS for ch in raw):
        raise ValueError(f"Unsafe pytest --ignore path: {raw!r}")
    _check_safe_test_path(raw)


def _strip_ansi(text: str) -> str:
    return _ANSI_ESCAPE_RE.sub("", text)


def _parse_package_json_dict(workspace_files: Mapping[str, str]) -> Mapping[str, object]:
    raw = workspace_files.get("package.json")
    if not raw:
        for key, value in workspace_files.items():
            if normalize_policy_path(key) == "package.json":
                raw = value
                break
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, Mapping) else {}


def _parse_package_json_deps(workspace_files: Mapping[str, str]) -> set[str]:
    parsed = _parse_package_json_dict(workspace_files)
    deps: set[str] = set()
    for section in ("dependencies", "devDependencies"):
        table = parsed.get(section)
        if isinstance(table, Mapping):
            for name in table:
                if isinstance(name, str):
                    deps.add(name.strip().lower())
    return deps


def _parse_package_test_script(workspace_files: Mapping[str, str]) -> str:
    parsed = _parse_package_json_dict(workspace_files)
    scripts = parsed.get("scripts")
    if isinstance(scripts, Mapping):
        raw_test = scripts.get("test")
        if isinstance(raw_test, str):
            return raw_test.strip().lower()
    return ""


def validate_node_test_command(command: Sequence[str]) -> list[str]:
    """Validate Node/Vitest/Jest/node --test commands against injection and eval flags."""
    cmd = list(command)
    if not cmd:
        raise ValueError("Node test command must not be empty")
    for token in cmd:
        if any(ch in _SHELL_META_CHARS for ch in token):
            raise ValueError(f"Disallowed shell character in command token: {token!r}")
    head = cmd[0]
    if head == "node":
        if len(cmd) < 2 or "--test" not in cmd[1:]:
            raise ValueError(
                "Only 'node --test ...' is permitted for direct node execution "
                "(node -e/-p/--eval/--require are forbidden)"
            )
        for token in cmd[1:]:
            flag = token.split("=", 1)[0]
            if flag in _NODE_TEST_FLAGS_DISALLOWED:
                raise ValueError(f"Disallowed node flag in test command: {token!r}")
            if ".." in token.split("/") or token.startswith("/"):
                raise ValueError(f"Unsafe path argument in node --test command: {token!r}")
        return cmd
    if head == "npm":
        if cmd not in (["npm", "test"], ["npm", "run", "test"]):
            raise ValueError(f"Only 'npm test' is allowed for npm commands, got {cmd!r}")
        return cmd
    if head == "npx":
        idx = 1
        if idx < len(cmd) and cmd[idx] == "--no-install":
            idx += 1
        if idx >= len(cmd) or cmd[idx] not in {"vitest", "jest"}:
            raise ValueError("Only 'npx [--no-install] vitest|jest ...' commands are allowed")
        return cmd
    if head in _NODE_BIN_PATHS:
        return cmd
    raise ValueError(f"Unsupported Node command: {head!r}")


def _validate_node_command_tokens(tokens: list[str]) -> list[str]:
    if tokens[0] == "node":
        return validate_node_test_command(tokens)
    if tokens[0] == "npm":
        if tokens in (["npm", "test"], ["npm", "run", "test"]):
            return tokens
        raise ValueError("Only 'npm test' is allowed for npm test commands")
    if tokens[0] == "npx":
        idx = 1
        if idx < len(tokens) and tokens[idx] == "--no-install":
            idx += 1
        if idx >= len(tokens) or tokens[idx] not in {"vitest", "jest"}:
            raise ValueError("Only 'npx [--no-install] vitest|jest ...' commands are allowed")
        rest = tokens[idx + 1 :]
    elif tokens[0] in {"vitest", "jest"}:
        tokens = ["npx", "--no-install", *tokens]
        rest = tokens[3:]
    elif tokens[0] in _NODE_BIN_PATHS:
        rest = tokens[1:]
    else:
        raise ValueError("Disallowed Node test command")

    idx = 0
    while idx < len(rest):
        token = rest[idx]
        if token in _NODE_SAFE_FLAGS:
            idx += 1
            continue
        if token in {"--reporter=verbose", "--reporter=basic", "--reporter=dot"}:
            idx += 1
            continue
        if token in {"-t", "--testNamePattern"}:
            if idx + 1 >= len(rest):
                raise ValueError(f"Flag {token} requires an argument")
            idx += 2
            continue
        if token.startswith("-"):
            raise ValueError(f"Disallowed Node test flag: {token!r}")
        _check_safe_test_path(token)
        idx += 1
    return tokens


def validate_test_command(raw: str | Sequence[str]) -> list[str]:
    """Validate pytest/vitest/jest/node --test commands against a strict allowlist."""
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ValueError("test_command must not be empty")
        if any(ch in _SHELL_META_CHARS for ch in text):
            raise ValueError("test_command contains disallowed shell characters")
        try:
            tokens = shlex.split(text)
        except ValueError as exc:
            raise ValueError(f"Invalid test_command quoting: {exc}") from exc
    else:
        tokens = [str(tok) for tok in raw]
        if not tokens:
            raise ValueError("test_command must not be empty")
        for token in tokens:
            if not token or not token.strip():
                raise ValueError("test_command must not contain empty tokens")
            if any(ch in _SHELL_META_CHARS for ch in token):
                raise ValueError("test_command contains disallowed shell characters")
    if not tokens:
        raise ValueError("test_command must not be empty")

    if tokens[0] in {"npm", "npx", "vitest", "jest", "node"} or tokens[0] in _NODE_BIN_PATHS:
        return _validate_node_command_tokens(tokens)

    if tokens[0] == "pytest":
        args = tokens[1:]
    elif (
        tokens[0] in {"python", "python3"}
        and len(tokens) >= 3
        and tokens[1] == "-m"
        and tokens[2] == "pytest"
    ):
        args = tokens[3:]
    else:
        raise ValueError(
            "Only 'pytest', 'python -m pytest', 'npx [--no-install] vitest|jest', "
            "'npm test', or 'node --test' commands are allowed"
        )

    idx = 0
    while idx < len(args):
        token = args[idx]
        if token in _SAFE_PYTEST_BOOL_FLAGS:
            idx += 1
            continue
        if token.startswith("--tb="):
            mode = token.split("=", 1)[1]
            if mode not in _SAFE_TB_MODES:
                raise ValueError(f"Disallowed --tb mode: {mode!r}")
            idx += 1
            continue
        if token.startswith("--maxfail="):
            value = token.split("=", 1)[1]
            if not value.isdigit() or int(value) < 1:
                raise ValueError(f"Invalid --maxfail value: {value!r}")
            idx += 1
            continue
        if token.startswith("--ignore="):
            ignore_path = token.split("=", 1)[1]
            _check_safe_ignore_path(ignore_path)
            idx += 1
            continue
        if token == "--ignore":
            if idx + 1 >= len(args):
                raise ValueError("Flag --ignore requires an argument")
            _check_safe_ignore_path(args[idx + 1])
            idx += 2
            continue
        if token in {"-k", "-m", "--maxfail"}:
            if idx + 1 >= len(args):
                raise ValueError(f"Flag {token} requires an argument")
            val = args[idx + 1]
            if token == "--maxfail" and (not val.isdigit() or int(val) < 1):
                raise ValueError(f"Invalid --maxfail value: {val!r}")
            idx += 2
            continue
        if token.startswith("-"):
            raise ValueError(f"Disallowed pytest flag: {token!r}")

        path_part = token.split("::", 1)[0]
        _check_safe_test_path(path_part)
        idx += 1
    return tokens


def resolve_npm_test_command(
    command: Sequence[str],
    workspace_files: Mapping[str, str],
) -> list[str]:
    """Resolve `npm [run] test` into a validated direct runner argv when safe & possible."""
    cmd = list(command)
    if cmd not in (["npm", "test"], ["npm", "run", "test"]):
        return cmd
    parsed = _parse_package_json_dict(workspace_files)
    scripts = parsed.get("scripts")
    if not isinstance(scripts, Mapping):
        return cmd
    raw_script = scripts.get("test")
    if not isinstance(raw_script, str) or not raw_script.strip():
        return cmd
    script_text = raw_script.strip()
    if any(tok in script_text for tok in ("&&", "||", "$(", ";", "|", "`", "<", ">", "\n", "\r")):
        return cmd
    try:
        resolved = validate_test_command(script_text)
    except ValueError:
        return cmd
    if resolved in (["npm", "test"], ["npm", "run", "test"]):
        return cmd
    return resolved


validate_pytest_command = validate_test_command


def _command_language_hint(command: Sequence[str] | None) -> LanguageId | None:
    if not command:
        return None
    tokens = [tok.strip().lower() for tok in command if tok.strip()]
    if not tokens:
        return None
    first = PurePosixPath(tokens[0]).name
    if first == "pytest":
        return "python"
    if (
        first in {"python", "python3"}
        and len(tokens) >= 3
        and tokens[1] == "-m"
        and tokens[2] == "pytest"
    ):
        return "python"
    if first in {"vitest", "jest", "npm", "npx", "pnpm", "yarn", "node"}:
        return "node"
    joined = " ".join(tokens)
    if "vitest" in joined or "jest" in joined:
        return "node"
    if "pytest" in joined:
        return "python"
    return None


def is_python_test_path(rel_path: str) -> bool:
    posix = PurePosixPath(normalize_policy_path(rel_path))
    parts = [p.lower() for p in posix.parts]
    name = posix.name.lower()
    if any(part in ("test", "tests") for part in parts[:-1]):
        return True
    return name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"


def is_node_test_path(rel_path: str) -> bool:
    posix = PurePosixPath(normalize_policy_path(rel_path))
    parts = [p.lower() for p in posix.parts]
    name = posix.name.lower()
    if any(part in ("__tests__", "test", "tests") for part in parts[:-1]):
        return True
    return name.endswith(_NODE_TEST_SUFFIXES)


def is_any_test_path(rel_path: str) -> bool:
    return is_python_test_path(rel_path) or is_node_test_path(rel_path)


_RUNNER_SHADOW_FILENAMES = frozenset(
    {
        "pytest.py",
        "_pytest.py",
        "sitecustomize.py",
        "usercustomize.py",
        ".pnp.cjs",
        ".pnp.loader.mjs",
    }
)


def is_runner_shadowing_path(rel_path: str) -> bool:
    """Return True for files that shadow Python/Node startup or test-runner imports."""
    posix = PurePosixPath(normalize_policy_path(rel_path))
    parts = [p.lower() for p in posix.parts]
    name = posix.name.lower()
    if name in _RUNNER_SHADOW_FILENAMES:
        return True
    if name.endswith(".pth"):
        return True
    if any(part in ("_pytest", "node_modules") for part in parts):
        return True
    return len(parts) >= 2 and parts[-2] == "pytest" and name == "__init__.py"


_EXPLICIT_RUNNER_DEPS = frozenset({"iniconfig", "pluggy", "packaging", "py", "pytest", "_pytest"})


@lru_cache(maxsize=1)
def _shadowed_python_module_names() -> frozenset[str]:
    names: set[str] = set(sys.stdlib_module_names)
    names.update(_EXPLICIT_RUNNER_DEPS)
    with contextlib.suppress(Exception):
        names.update(importlib.metadata.packages_distributions().keys())
    return frozenset(names)


def shadowed_stdlib_or_package_name(rel_path: str) -> str | None:
    """Return shadowed stdlib/installed module name for a top-level Python module."""
    posix = PurePosixPath(normalize_policy_path(rel_path))
    parts = posix.parts
    if len(parts) == 1 and parts[0].endswith(".py"):
        mod_name = parts[0][:-3]
    elif len(parts) == 2 and parts[1] == "__init__.py":
        mod_name = parts[0]
    else:
        return None
    if not mod_name or not mod_name.isidentifier():
        return None
    shadowed = _shadowed_python_module_names()
    if mod_name in shadowed or mod_name.lower() in _EXPLICIT_RUNNER_DEPS:
        return mod_name
    return None


def is_stdlib_or_installed_shadowing_path(rel_path: str) -> bool:
    """Return True if path is a top-level module shadowing stdlib or an installed package."""
    return shadowed_stdlib_or_package_name(rel_path) is not None


def is_node_protected_config(rel_path: str) -> bool:
    normalized = normalize_policy_path(rel_path)
    if is_policy_file(normalized):
        return True
    name = PurePosixPath(normalized).name.lower()
    if name in _NODE_PROTECTED_FILENAMES:
        return True
    return any(name.startswith(prefix) for prefix in _NODE_PROTECTED_PREFIXES)


def detect_language(
    workspace_files: Mapping[str, str],
    test_command: Sequence[str] | None = None,
) -> LanguageId:
    cmd_hint = _command_language_hint(test_command)
    if cmd_hint is not None:
        return cmd_hint

    has_package_json = any(normalize_policy_path(k) == "package.json" for k in workspace_files)
    if not has_package_json:
        return "python"

    has_pyproject = any(normalize_policy_path(k) == "pyproject.toml" for k in workspace_files)
    has_py_tests = any(
        k.endswith(".py") and is_python_test_path(k) for k in workspace_files
    )
    deps = _parse_package_json_deps(workspace_files)
    test_script = _parse_package_test_script(workspace_files)
    if "vitest" in deps or "jest" in deps or "node --test" in test_script:
        return "node"
    if not has_pyproject and not has_py_tests:
        return "node"
    return "python"


class LanguageAdapter(ABC):
    language: LanguageId
    display_name: str

    @abstractmethod
    def default_test_command(self, workspace_files: Mapping[str, str]) -> list[str]: ...

    @abstractmethod
    def build_repro_command(self, report: FailureReport, triage: TriageResult) -> list[str]: ...

    @abstractmethod
    def is_test_file(self, rel_path: str) -> bool: ...

    @abstractmethod
    def is_protected_config(self, rel_path: str) -> bool: ...

    @abstractmethod
    def extract_failure_signature(
        self, triage: TriageResult | None, stdout: str, stderr: str
    ) -> list[str]: ...

    @abstractmethod
    def matches_failure_signature(
        self, combined_output: str, triage: TriageResult, report: FailureReport
    ) -> tuple[bool, bool, str]: ...


class PythonPytestAdapter(LanguageAdapter):
    language: LanguageId = "python"
    display_name: str = "Python"

    def default_test_command(self, workspace_files: Mapping[str, str]) -> list[str]:
        del workspace_files
        return ["pytest", "-q"]

    def build_repro_command(self, report: FailureReport, triage: TriageResult) -> list[str]:
        base = list(report.test_command) if report.test_command else ["pytest", "-q"]
        target = (report.failing_test_hint or triage.failing_test_id).strip()
        if target and "::" in target:
            target_file = target.split("::", 1)[0].strip()
            if target_file in base:
                return base
            return [*base, target]
        return base

    def is_test_file(self, rel_path: str) -> bool:
        return is_python_test_path(rel_path)

    def is_protected_config(self, rel_path: str) -> bool:
        return is_policy_file(rel_path)

    def extract_failure_signature(
        self, triage: TriageResult | None, stdout: str, stderr: str
    ) -> list[str]:
        items: set[str] = set()
        if triage is not None and triage.failing_test_id.strip():
            items.add(f"test:{triage.failing_test_id.strip()}")

        combined = f"{stdout}\n{stderr}"
        for match in _PY_FAILED_LINE_RE.finditer(combined):
            node_id = match.group(1).strip()
            if node_id:
                items.add(f"test:{node_id}")

        if items:
            return sorted(items)

        frames = _PY_TRACEBACK_FRAME_RE.findall(combined)
        if frames:
            file_path, func_name = frames[-1]
            items.add(f"frame:{file_path.strip()}:{func_name.strip()}")

        if triage is not None and triage.exception_type.strip():
            items.add(f"exc:{triage.exception_type.strip()}")
        else:
            for line in reversed(combined.splitlines()):
                exc_match = _PY_EXCEPTION_LINE_RE.match(line.strip())
                if exc_match:
                    items.add(f"exc:{exc_match.group(1)}")
                    break

        if not items:
            items.add("unknown_failure")
        return sorted(items)

    def matches_failure_signature(
        self, combined_output: str, triage: TriageResult, report: FailureReport
    ) -> tuple[bool, bool, str]:
        lower_out = combined_output.lower()
        expected_exception = (report.expected_exception_hint or triage.exception_type).strip()
        matched_exception = bool(expected_exception) and expected_exception.lower() in lower_out

        test_target = (report.failing_test_hint or triage.failing_test_id).strip()
        test_name = test_target.split("::")[-1].strip() if test_target else ""
        matched_test_id = bool(test_target) and (
            test_target.lower() in lower_out
            or (bool(test_name) and test_name.lower() in lower_out)
        )
        return matched_exception, matched_test_id, expected_exception


class NodeJsTsAdapter(LanguageAdapter):
    language: LanguageId = "node"
    display_name: str = "TypeScript/JavaScript"

    def default_test_command(self, workspace_files: Mapping[str, str]) -> list[str]:
        deps = _parse_package_json_deps(workspace_files)
        if "vitest" in deps:
            return ["npx", "--no-install", "vitest", "run"]
        if "jest" in deps:
            return ["npx", "--no-install", "jest", "--ci"]
        if "node --test" in _parse_package_test_script(workspace_files):
            return ["node", "--test"]
        return ["npx", "--no-install", "vitest", "run"]

    def build_repro_command(self, report: FailureReport, triage: TriageResult) -> list[str]:
        base = (
            list(report.test_command)
            if report.test_command
            else ["npx", "--no-install", "vitest", "run"]
        )
        target = (report.failing_test_hint or triage.failing_test_id).strip()
        if not target:
            return base
        file_part = target.split("::", 1)[0].split(" > ", 1)[0].split(" › ", 1)[0].strip()
        file_part = normalize_policy_path(file_part)
        if (
            file_part
            and not file_part.startswith("/")
            and ".." not in file_part.split("/")
            and " " not in file_part
            and any(file_part.lower().endswith(suffix) for suffix in _NODE_TEST_SUFFIXES)
            and file_part not in base
        ):
            return [*base, file_part]
        return base

    def is_test_file(self, rel_path: str) -> bool:
        return is_node_test_path(rel_path)

    def is_protected_config(self, rel_path: str) -> bool:
        return is_node_protected_config(rel_path)

    def extract_failure_signature(
        self, triage: TriageResult | None, stdout: str, stderr: str
    ) -> list[str]:
        items: set[str] = set()
        if triage is not None and triage.failing_test_id.strip():
            items.add(f"test:{triage.failing_test_id.strip()}")

        combined = _strip_ansi(f"{stdout}\n{stderr}")
        for match in _NODE_FAIL_FILE_RE.finditer(combined):
            path_part = normalize_policy_path(match.group(1).strip())
            if path_part:
                items.add(f"file:{path_part}")
        for match in _NODE_CROSS_TEST_RE.finditer(combined):
            label = " ".join(match.group(1).split())
            if label:
                items.add(f"test:{label}")
        for match in _NODE_DOT_TEST_RE.finditer(combined):
            label = " ".join(match.group(1).split())
            if label:
                items.add(f"test:{label}")
        for match in _NODE_TAP_CROSS_RE.finditer(combined):
            label = " ".join(match.group(1).split())
            if label:
                items.add(f"test:{label}")
        for match in _NODE_TAP_NOT_OK_RE.finditer(combined):
            label = " ".join(match.group(1).split())
            if label:
                items.add(f"test:{label}")

        if items:
            return sorted(items)

        frames = _NODE_V8_FRAME_RE.findall(combined)
        for frame_path, line_no, _col_no in frames:
            if "node_modules" in frame_path:
                continue
            items.add(f"frame:{normalize_policy_path(frame_path)}:{line_no}")
            break

        err_match = _NODE_ERROR_RE.search(combined)
        if err_match:
            items.add(f"exc:{err_match.group(1)}")
        elif triage is not None and triage.exception_type.strip():
            items.add(f"exc:{triage.exception_type.strip()}")

        if not items:
            items.add("unknown_failure")
        return sorted(items)

    def matches_failure_signature(
        self, combined_output: str, triage: TriageResult, report: FailureReport
    ) -> tuple[bool, bool, str]:
        cleaned = _strip_ansi(combined_output)
        lower_out = cleaned.lower()
        expected_exception = (report.expected_exception_hint or triage.exception_type).strip()
        matched_exception = bool(expected_exception) and expected_exception.lower() in lower_out
        if (
            not matched_exception
            and expected_exception.lower()
            in {"assertionerror", "jestassertionerror", "err_assertion", "error"}
            and (
                "fail " in lower_out
                or "× " in cleaned
                or "✕ " in cleaned
                or "● " in cleaned
                or "✖ " in cleaned
                or "not ok " in lower_out
            )
            and (
                "expect(" in lower_out
                or "expected" in lower_out
                or "received" in lower_out
                or "actual" in lower_out
                or "err_assertion" in lower_out
            )
        ):
            matched_exception = True

        test_target = (report.failing_test_hint or triage.failing_test_id).strip()
        leaf = (
            test_target.split("::")[-1].split(" › ")[-1].split(" > ")[-1].strip()
            if test_target
            else ""
        )
        file_part = test_target.split("::", 1)[0].strip() if test_target else ""
        matched_test_id = bool(test_target) and (
            test_target.lower() in lower_out
            or (bool(leaf) and leaf.lower() in lower_out)
            or (bool(file_part) and file_part.lower() in lower_out)
        )
        return matched_exception, matched_test_id, expected_exception


_PYTHON_ADAPTER = PythonPytestAdapter()
_NODE_ADAPTER = NodeJsTsAdapter()


def get_language_adapter(language: LanguageId) -> LanguageAdapter:
    return _NODE_ADAPTER if language == "node" else _PYTHON_ADAPTER
