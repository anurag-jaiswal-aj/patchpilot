from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict

ReportFormat = Literal["junit_xml", "jest_json"]

MAX_REPORT_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap before parsing.
_FORBIDDEN_XML_DECL_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class TestReportSummary(BaseModel):
    __test__ = False
    model_config = ConfigDict(frozen=True)

    format: ReportFormat
    total: int
    passed: int
    failed: int
    errors: int
    skipped: int
    passed_ids: tuple[str, ...] = ()
    failed_ids: tuple[str, ...] = ()
    skipped_ids: tuple[str, ...] = ()


def detect_report_format(command: Sequence[str]) -> ReportFormat | None:
    """Return the structured report format supported by `command`, or None."""
    if not command:
        return None
    first = PurePosixPath(command[0]).name.lower()
    if first == "pytest":
        return "junit_xml"
    if (
        first in {"python", "python3"}
        and len(command) >= 3
        and command[1] == "-m"
        and command[2] == "pytest"
    ):
        return "junit_xml"
    if first == "node" and "--test" in command[1:]:
        return "junit_xml"
    if first == "vitest":
        return "junit_xml"
    if first == "jest":
        return "jest_json"
    if first == "npx":
        idx = 1
        if idx < len(command) and command[idx] == "--no-install":
            idx += 1
        if idx < len(command):
            tool = PurePosixPath(command[idx]).name.lower()
            if tool == "vitest":
                return "junit_xml"
            if tool == "jest":
                return "jest_json"
    return None


def _strip_flag_pairs(args: list[str], *, flag_names: set[str]) -> list[str]:
    cleaned: list[str] = []
    idx = 0
    while idx < len(args):
        token = args[idx]
        if any(token.startswith(f"{name}=") for name in flag_names):
            idx += 1
            continue
        if token in flag_names:
            idx += 2
            continue
        cleaned.append(token)
        idx += 1
    return cleaned


def inject_report_args(
    command: Sequence[str],
    report_path: str,
) -> tuple[list[str], ReportFormat | None]:
    """Augment recognized test-runner argv to emit a structured report at `report_path`."""
    cmd = list(command)
    fmt = detect_report_format(cmd)
    if fmt is None:
        return cmd, None

    first = PurePosixPath(cmd[0]).name.lower()
    if first == "pytest":
        rest = _strip_flag_pairs(cmd[1:], flag_names={"--junitxml", "--junit-xml"})
        return [cmd[0], f"--junitxml={report_path}", *rest], "junit_xml"

    if (
        first in {"python", "python3"}
        and len(cmd) >= 3
        and cmd[1] == "-m"
        and cmd[2] == "pytest"
    ):
        rest = _strip_flag_pairs(cmd[3:], flag_names={"--junitxml", "--junit-xml"})
        return [*cmd[:3], f"--junitxml={report_path}", *rest], "junit_xml"

    if first == "node" and "--test" in cmd[1:]:
        test_idx = cmd.index("--test", 1)
        prefix = cmd[: test_idx + 1]
        rest = _strip_flag_pairs(
            cmd[test_idx + 1 :],
            flag_names={"--test-reporter", "--test-reporter-destination"},
        )
        return [
            *prefix,
            "--test-reporter=spec",
            "--test-reporter-destination=stdout",
            "--test-reporter=junit",
            f"--test-reporter-destination={report_path}",
            *rest,
        ], "junit_xml"

    if first == "npx":
        idx = 1
        if idx < len(cmd) and cmd[idx] == "--no-install":
            idx += 1
        tool = PurePosixPath(cmd[idx]).name.lower()
        prefix = cmd[: idx + 1]
        rest = cmd[idx + 1 :]
    else:
        tool = first
        prefix = [cmd[0]]
        rest = cmd[1:]

    if tool == "vitest":
        if rest and rest[0] == "run":
            prefix = [*prefix, "run"]
            rest = rest[1:]
        rest = _strip_flag_pairs(
            rest,
            flag_names={"--reporter", "--outputFile", "--outputFile.junit"},
        )
        return [
            *prefix,
            "--reporter=default",
            "--reporter=junit",
            f"--outputFile.junit={report_path}",
            *rest,
        ], "junit_xml"

    if tool == "jest":
        cleaned_rest = [
            tok for tok in _strip_flag_pairs(rest, flag_names={"--outputFile"}) if tok != "--json"
        ]
        return [*prefix, "--json", f"--outputFile={report_path}", *cleaned_rest], "jest_json"

    return cmd, None


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def parse_junit_xml(raw: str) -> TestReportSummary | None:
    """Safely parse JUnit XML (rejecting oversized payloads and DTD/ENTITY declarations)."""
    if not raw or not raw.strip():
        return None
    encoded = raw.encode("utf-8", errors="replace")
    if len(encoded) > MAX_REPORT_BYTES:
        return None
    if _FORBIDDEN_XML_DECL_RE.search(raw):
        return None
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return None

    root_tag = _local_tag(root.tag)
    if root_tag not in {"testsuites", "testsuite"}:
        return None

    passed_ids: list[str] = []
    failed_ids: list[str] = []
    skipped_ids: list[str] = []
    failed_count = 0
    error_count = 0

    for elem in root.iter():
        if _local_tag(elem.tag) != "testcase":
            continue
        classname = (elem.attrib.get("classname") or "").strip()
        name = (elem.attrib.get("name") or "").strip()
        test_id = f"{classname}::{name}" if classname else name
        if not test_id:
            test_id = "<unnamed>"

        child_tags = {_local_tag(child.tag) for child in list(elem)}
        if "error" in child_tags:
            error_count += 1
            failed_ids.append(test_id)
        elif "failure" in child_tags or elem.attrib.get("failure"):
            failed_count += 1
            failed_ids.append(test_id)
        elif "skipped" in child_tags:
            skipped_ids.append(test_id)
        else:
            passed_ids.append(test_id)

    total = len(passed_ids) + len(failed_ids) + len(skipped_ids)
    return TestReportSummary(
        format="junit_xml",
        total=total,
        passed=len(passed_ids),
        failed=failed_count,
        errors=error_count,
        skipped=len(skipped_ids),
        passed_ids=tuple(passed_ids),
        failed_ids=tuple(failed_ids),
        skipped_ids=tuple(skipped_ids),
    )


def parse_jest_json(raw: str) -> TestReportSummary | None:
    """Safely parse Jest native `--json --outputFile=...` report."""
    if not raw or not raw.strip():
        return None
    if len(raw.encode("utf-8", errors="replace")) > MAX_REPORT_BYTES:
        return None
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    test_results = data.get("testResults")
    if not isinstance(test_results, list):
        return None

    passed_ids: list[str] = []
    failed_ids: list[str] = []
    skipped_ids: list[str] = []
    failed_count = 0
    error_count = 0

    for suite in test_results:
        if not isinstance(suite, dict):
            continue
        suite_name = str(suite.get("name") or "").strip()
        assertions = suite.get("assertionResults")
        if not isinstance(assertions, list) or not assertions:
            if suite.get("status") == "failed":
                error_count += 1
                failed_ids.append(suite_name or "<suite_error>")
            continue
        for assertion in assertions:
            if not isinstance(assertion, dict):
                continue
            full_name = str(
                assertion.get("fullName") or assertion.get("title") or ""
            ).strip()
            test_id = f"{suite_name}::{full_name}" if (suite_name and full_name) else (
                full_name or suite_name or "<unnamed>"
            )
            status = str(assertion.get("status") or "").lower()
            if status == "passed":
                passed_ids.append(test_id)
            elif status == "failed":
                failed_count += 1
                failed_ids.append(test_id)
            elif status in {"pending", "skipped", "todo", "disabled"}:
                skipped_ids.append(test_id)
            else:
                error_count += 1
                failed_ids.append(test_id)

    total = len(passed_ids) + len(failed_ids) + len(skipped_ids)
    return TestReportSummary(
        format="jest_json",
        total=total,
        passed=len(passed_ids),
        failed=failed_count,
        errors=error_count,
        skipped=len(skipped_ids),
        passed_ids=tuple(passed_ids),
        failed_ids=tuple(failed_ids),
        skipped_ids=tuple(skipped_ids),
    )


def parse_test_report(raw: str, report_format: ReportFormat) -> TestReportSummary | None:
    if report_format == "jest_json":
        return parse_jest_json(raw)
    return parse_junit_xml(raw)


def read_safe_report_file(
    report_path: Path, report_format: ReportFormat
) -> TestReportSummary | None:
    """Safely read a regular report file without blocking on FIFOs or following symlinks."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(report_path), flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_REPORT_BYTES:
            return None
        chunks: list[bytes] = []
        remaining = MAX_REPORT_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > MAX_REPORT_BYTES:
            return None
        return parse_test_report(raw.decode("utf-8", errors="replace"), report_format)
    except OSError:
        return None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def verify_test_report_parity(
    base: TestReportSummary | None,
    patched: TestReportSummary | None,
    *,
    require_baseline_failure: bool = True,
    strict_skip_count: bool = True,
) -> tuple[bool, list[str]]:
    """Verify patched run executed tests honestly and resolved baseline failures without drops."""
    reasons: list[str] = []
    if patched is None:
        return (
            False,
            [
                "Missing or malformed structured test report "
                "(exit code alone is not proof that tests ran)"
            ],
        )
    if patched.total == 0 or patched.passed == 0:
        reasons.append(
            f"Zero tests executed/passed in structured test report "
            f"(total={patched.total}, passed={patched.passed})"
        )
    if patched.failed > 0 or patched.errors > 0:
        preview = ", ".join(patched.failed_ids[:5])
        suffix = f" ({preview})" if preview else ""
        reasons.append(
            f"Structured test report shows failures/errors "
            f"(failed={patched.failed}, errors={patched.errors}){suffix}"
        )

    if require_baseline_failure and (base is None or len(base.failed_ids) == 0):
        reasons.append(
            "Baseline structured test report did not record any failing test IDs"
        )

    if base is not None:
        expected_passed = Counter(base.passed_ids) + Counter(base.failed_ids)
        patched_passed = Counter(patched.passed_ids)
        patched_skipped_set = set(patched.skipped_ids)
        shortfalls: list[str] = []
        for tid, exp_count in expected_passed.items():
            got_count = patched_passed.get(tid, 0)
            if got_count < exp_count:
                skip_note = " (skipped)" if tid in patched_skipped_set else ""
                shortfalls.append(
                    f"{tid} (expected >= {exp_count}, got {got_count}){skip_note}"
                )
        if shortfalls:
            reasons.append(
                "Baseline test ID pass counts not preserved in patched report: "
                + ", ".join(shortfalls[:5])
            )
        if strict_skip_count and patched.skipped > base.skipped:
            reasons.append(
                f"Skipped test count increased (base={base.skipped}, patched={patched.skipped})"
            )
        if patched.total < base.total:
            reasons.append(
                f"Executed test count dropped (base={base.total}, patched={patched.total})"
            )

    return (len(reasons) == 0, reasons)
