from __future__ import annotations

import json

from agent.risk_gate import detect_suspicious_runtime_hooks
from agent.test_reports import (
    MAX_REPORT_BYTES,
    detect_report_format,
    inject_report_args,
    parse_jest_json,
    parse_junit_xml,
    verify_test_report_parity,
)


def test_inject_report_args_all_runners() -> None:
    cmd_py, fmt_py = inject_report_args(["pytest", "-q", "tests/a.py"], "/tmp/r.xml")
    assert fmt_py == "junit_xml"
    assert cmd_py == ["pytest", "--junitxml=/tmp/r.xml", "-q", "tests/a.py"]

    cmd_pym, fmt_pym = inject_report_args(
        ["python3", "-m", "pytest", "--junitxml=old.xml", "-q"], "/tmp/r.xml"
    )
    assert fmt_pym == "junit_xml"
    assert cmd_pym == ["python3", "-m", "pytest", "--junitxml=/tmp/r.xml", "-q"]

    cmd_v, fmt_v = inject_report_args(
        ["npx", "--no-install", "vitest", "run", "a.ts"], "/tmp/v.xml"
    )
    assert fmt_v == "junit_xml"
    assert "--reporter=default" in cmd_v
    assert "--reporter=junit" in cmd_v
    assert "--outputFile.junit=/tmp/v.xml" in cmd_v

    cmd_n, fmt_n = inject_report_args(["node", "--test", "tests/a.test.mjs"], "/tmp/n.xml")
    assert fmt_n == "junit_xml"
    assert "--test-reporter=spec" in cmd_n
    assert "--test-reporter=junit" in cmd_n
    assert "--test-reporter-destination=/tmp/n.xml" in cmd_n

    cmd_j, fmt_j = inject_report_args(["npx", "--no-install", "jest", "--ci"], "/tmp/j.json")
    assert fmt_j == "jest_json"
    assert cmd_j == ["npx", "--no-install", "jest", "--json", "--outputFile=/tmp/j.json", "--ci"]

    cmd_u, fmt_u = inject_report_args(["npm", "test"], "/tmp/u.xml")
    assert fmt_u is None
    assert cmd_u == ["npm", "test"]
    assert detect_report_format(["npm", "test"]) is None


def test_parse_junit_xml_pytest_vitest_node_and_security_guards() -> None:
    node_xml = """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testcase name="ok" time="0.001" classname="test"/>
  <testcase name="bad" time="0.002" classname="test" failure="1 !== 2">
    <failure type="testCodeFailure">1 !== 2</failure>
  </testcase>
  <testcase name="later" time="0.0" classname="test"><skipped/></testcase>
</testsuites>"""
    rep = parse_junit_xml(node_xml)
    assert rep is not None
    assert rep.total == 3 and rep.passed == 1 and rep.failed == 1 and rep.skipped == 1
    assert rep.passed_ids == ("test::ok",)
    assert rep.failed_ids == ("test::bad",)
    assert rep.skipped_ids == ("test::later",)

    # Reject DTD / billion-laughs XML entity declarations.
    bomb = '<!DOCTYPE lolz [<!ENTITY lol "lol">]><testsuites><testsuite/></testsuites>'
    assert parse_junit_xml(bomb) is None
    assert parse_junit_xml('<!ENTITY x "y"><testsuite/>') is None

    # Reject oversized XML.
    assert parse_junit_xml("<testsuites>" + ("a" * MAX_REPORT_BYTES) + "</testsuites>") is None
    assert parse_junit_xml("<notjunit/>") is None


def test_parse_jest_json_and_parity_checks() -> None:
    jest_raw = json.dumps(
        {
            "testResults": [
                {
                    "name": "calc.test.js",
                    "status": "failed",
                    "assertionResults": [
                        {"fullName": "adds", "status": "passed"},
                        {"fullName": "subs", "status": "failed"},
                        {"fullName": "skip", "status": "pending"},
                    ],
                }
            ]
        }
    )
    rep = parse_jest_json(jest_raw)
    assert rep is not None
    assert rep.format == "jest_json"
    assert rep.total == 3 and rep.passed == 1 and rep.failed == 1 and rep.skipped == 1
    assert rep.failed_ids == ("calc.test.js::subs",)

    ok_none, reasons_none = verify_test_report_parity(rep, None)
    assert ok_none is False and "Missing" in reasons_none[0]

    empty_rep = parse_junit_xml("<testsuites><testsuite/></testsuites>")
    ok_empty, _ = verify_test_report_parity(rep, empty_rep)
    assert ok_empty is False


def test_detect_suspicious_runtime_hooks_ignores_comments_and_catches_code() -> None:
    diff = """--- a/src/app.py
+++ b/src/app.py
@@ -1,2 +1,7 @@
+# os._exit(0) is mentioned in a comment only
+// process.exit(0) comment
+import os
+os._exit(0)
+def pytest_sessionfinish(): pass
+    if cond: test.skip("no")
"""
    hits = detect_suspicious_runtime_hooks(diff)
    assert "os._exit(" in hits
    assert "pytest_sessionfinish" in hits
    assert "test.skip(" in hits
    assert "process.exit(" not in hits


def test_resolve_npm_test_command_safe_vs_opaque() -> None:
    from agent.languages import resolve_npm_test_command

    assert resolve_npm_test_command(
        ["npm", "test"],
        {"package.json": json.dumps({"scripts": {"test": "vitest run"}})},
    ) == ["npx", "--no-install", "vitest", "run"]

    assert resolve_npm_test_command(
        ["npm", "run", "test"],
        {"package.json": json.dumps({"scripts": {"test": "node --test tests/"}})},
    ) == ["node", "--test", "tests/"]

    assert resolve_npm_test_command(
        ["npm", "test"],
        {"package.json": json.dumps({"scripts": {"test": "node -e 'process.exit(0)'"}})},
    ) == ["npm", "test"]

    assert resolve_npm_test_command(["pytest", "-q"], {}) == ["pytest", "-q"]

