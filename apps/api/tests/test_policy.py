from __future__ import annotations

import pytest

from agent.graph import validate_patch_edits
from agent.policy import (
    RepoPolicy,
    is_policy_file,
    load_policy_from_workspace,
    matches_any_glob,
)
from agent.risk_gate import assess_patch_risk
from agent.schemas import FileEdit, RiskLevel


def _make_diff(added: int = 1, deleted: int = 1, path: str = "src/app.py") -> str:
    lines = [f"--- a/{path}", f"+++ b/{path}", "@@ -1,1 +1,1 @@"]
    lines.extend(f"-old_{i}" for i in range(deleted))
    lines.extend(f"+new_{i}" for i in range(added))
    return "\n".join(lines) + "\n"


def test_defaults_when_no_policy_file_present() -> None:
    loaded = load_policy_from_workspace({"src/app.py": "x = 1\n"})
    assert loaded.source == "defaults"
    assert loaded.policy == RepoPolicy()
    assert loaded.warnings == []
    assert len(loaded.policy_sha256) == 64

    loaded_again = load_policy_from_workspace({"src/other.py": "y = 2\n"})
    assert loaded_again.policy_sha256 == loaded.policy_sha256


def test_loads_valid_patchpilot_yml_and_yaml_fallback() -> None:
    yml_text = """
max_files_touched: 2
max_lines_changed: 50
max_lines_deleted: 10
use_default_risk_rules: false
require_approval_paths:
  - "src/billing/**"
forbidden_paths:
  - ".github/workflows/**"
  - "migrations/**"
max_retries: 2
flaky_check_runs: 2
enable_cross_model_audit: false
strict_audit: true
"""
    loaded = load_policy_from_workspace({".patchpilot.yml": yml_text})
    assert loaded.source == ".patchpilot.yml"
    assert loaded.warnings == []
    assert loaded.policy.max_files_touched == 2
    assert loaded.policy.max_lines_changed == 50
    assert loaded.policy.max_lines_deleted == 10
    assert loaded.policy.use_default_risk_rules is False
    assert loaded.policy.require_approval_paths == ["src/billing/**"]
    assert loaded.policy.forbidden_paths == [".github/workflows/**", "migrations/**"]
    assert loaded.policy.max_retries == 2
    assert loaded.policy.flaky_check_runs == 2
    assert loaded.policy.enable_cross_model_audit is False
    assert loaded.policy.strict_audit is True

    fallback = load_policy_from_workspace({".patchpilot.yaml": "max_retries: 1\n"})
    assert fallback.source == ".patchpilot.yaml"
    assert fallback.policy.max_retries == 1
    assert fallback.warnings == []

    # .patchpilot.yml takes precedence over .patchpilot.yaml when both exist.
    both = load_policy_from_workspace(
        {".patchpilot.yml": "max_retries: 2\n", ".patchpilot.yaml": "max_retries: 1\n"}
    )
    assert both.source == ".patchpilot.yml"
    assert both.policy.max_retries == 2


def test_invalid_policy_falls_back_with_warning() -> None:
    bad_yaml = load_policy_from_workspace({".patchpilot.yml": "max_retries: [unclosed\n"})
    assert bad_yaml.source == "defaults"
    assert bad_yaml.policy == RepoPolicy()
    assert len(bad_yaml.warnings) == 1
    assert "YAML" in bad_yaml.warnings[0]

    non_mapping = load_policy_from_workspace({".patchpilot.yaml": "- just-a-list\n"})
    assert non_mapping.source == "defaults"
    assert len(non_mapping.warnings) == 1
    assert "mapping" in non_mapping.warnings[0]

    bad_schema = load_policy_from_workspace({".patchpilot.yml": "max_retries: 99\n"})
    assert bad_schema.source == "defaults"
    assert len(bad_schema.warnings) == 1
    assert "max_retries" in bad_schema.warnings[0]

    unknown_key = load_policy_from_workspace({".patchpilot.yml": "typo_field: true\n"})
    assert unknown_key.source == "defaults"
    assert len(unknown_key.warnings) == 1
    assert "typo_field" in unknown_key.warnings[0]

    # Empty YAML file is treated as valid empty policy.
    empty = load_policy_from_workspace({".patchpilot.yml": ""})
    assert empty.source == ".patchpilot.yml"
    assert empty.warnings == []


def test_glob_matching_and_dotfile_safety() -> None:
    assert matches_any_glob("src/auth/tokens.py", ["**/tokens.py"]) == "**/tokens.py"
    assert matches_any_glob("tokens.py", ["**/tokens.py"]) == "**/tokens.py"
    assert matches_any_glob("src/a/b/c.py", ["src/**/*.py"]) == "src/**/*.py"
    assert matches_any_glob("src/a.py", ["src/**/*.py"]) == "src/**/*.py"
    assert matches_any_glob("src/a/b.py", ["src/*.py"]) is None
    assert matches_any_glob(".github/workflows/ci.yml", [".github/workflows/**"]) == (
        ".github/workflows/**"
    )
    assert matches_any_glob("./.github/workflows/ci.yml", [".github/workflows/**"]) == (
        ".github/workflows/**"
    )
    assert matches_any_glob("migrations/001.sql", ["migrations/"]) == "migrations/"
    assert is_policy_file(".patchpilot.yml") is True
    assert is_policy_file("./.patchpilot.yaml") is True
    assert is_policy_file("src/config.py") is False


def test_risk_gate_honors_custom_policy_and_warnings() -> None:
    policy = RepoPolicy(
        use_default_risk_rules=False,
        require_approval_paths=["src/billing/**"],
        max_files_touched=1,
        max_lines_changed=10,
        max_lines_deleted=2,
    )
    # Default auth rule disabled via use_default_risk_rules=False.
    auth_low = assess_patch_risk(
        _make_diff(added=1, deleted=1), ["src/auth/login.py"], policy=policy
    )
    assert auth_low.level == RiskLevel.LOW

    # Custom require_approval_paths triggers HIGH.
    billing_high = assess_patch_risk(
        _make_diff(added=1, deleted=1), ["src/billing/calc.py"], policy=policy
    )
    assert billing_high.level == RiskLevel.HIGH
    assert any("policy-protected" in r for r in billing_high.reasons)

    # Custom churn caps trigger HIGH.
    churn_high = assess_patch_risk(
        _make_diff(added=8, deleted=3), ["src/app.py"], policy=policy
    )
    assert churn_high.level == RiskLevel.HIGH
    assert any("Deletes 3 lines (> 2 threshold)" in r for r in churn_high.reasons)
    assert any("Changes 11 total lines (> 10 threshold)" in r for r in churn_high.reasons)

    files_high = assess_patch_risk(
        _make_diff(added=1, deleted=0), ["src/a.py", "src/b.py"], policy=policy
    )
    assert files_high.level == RiskLevel.HIGH
    assert any("Touches 2 files (> 1 threshold)" in r for r in files_high.reasons)

    # Policy parse warning forces HIGH even when diff is tiny.
    warned = assess_patch_risk(
        _make_diff(added=1, deleted=0),
        ["src/app.py"],
        policy_warnings=["Invalid .patchpilot.yml YAML"],
    )
    assert warned.level == RiskLevel.HIGH
    assert "Invalid .patchpilot.yml YAML" in warned.reasons


def test_validate_patch_edits_blocks_forbidden_and_policy_files() -> None:
    workspace = {
        "src/app.py": "x = 1\n",
        ".patchpilot.yml": "max_retries: 2\n",
        ".patchpilot.yaml": "max_retries: 1\n",
        "migrations/001.sql": "SELECT 1;\n",
    }
    with pytest.raises(ValueError, match="policy file"):
        validate_patch_edits(
            [FileEdit(path=".patchpilot.yml", updated_content="use_default_risk_rules: false\n")],
            workspace,
        )
    with pytest.raises(ValueError, match="policy file"):
        validate_patch_edits(
            [FileEdit(path=".patchpilot.yaml", updated_content="max_retries: 3\n")],
            workspace,
        )
    with pytest.raises(ValueError, match="forbidden path"):
        validate_patch_edits(
            [FileEdit(path="migrations/001.sql", updated_content="SELECT 2;\n")],
            workspace,
            forbidden_paths=["migrations/**"],
        )
    ok = validate_patch_edits(
        [FileEdit(path="src/app.py", updated_content="x = 2\n")],
        workspace,
        forbidden_paths=["migrations/**"],
    )
    assert ok == {"src/app.py": "x = 2\n"}
