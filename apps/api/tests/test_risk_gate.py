from __future__ import annotations

from agent.risk_gate import assess_patch_risk
from agent.schemas import RiskLevel


def _make_diff(added: int = 0, deleted: int = 0, path: str = "src/billing.py") -> str:
    lines = [f"--- a/{path}", f"+++ b/{path}", "@@ -1,1 +1,1 @@"]
    lines.extend(f"-old_{i}" for i in range(deleted))
    lines.extend(f"+new_{i}" for i in range(added))
    return "\n".join(lines) + "\n"


def test_low_risk_small_source_patch() -> None:
    assessment = assess_patch_risk(_make_diff(added=3, deleted=2), ["src/billing.py"])
    assert assessment.level == RiskLevel.LOW
    assert assessment.reasons == []
    assert assessment.lines_added == 3
    assert assessment.lines_deleted == 2
    assert assessment.total_changed_lines == 5


def test_boundary_values_stay_low_risk() -> None:
    assessment = assess_patch_risk(
        _make_diff(added=80, deleted=40),
        ["src/a.py", "src/b.py", "src/c.py"],
    )
    assert assessment.level == RiskLevel.LOW
    assert assessment.lines_deleted == 40
    assert assessment.total_changed_lines == 120
    assert len(assessment.files_touched) == 3


def test_high_risk_auth_security_file() -> None:
    assessment = assess_patch_risk(_make_diff(added=1, deleted=1), ["src/auth/jwt_verify.py"])
    assert assessment.level == RiskLevel.HIGH
    assert any("auth/security" in r for r in assessment.reasons)


def test_high_risk_database_migration() -> None:
    assessment = assess_patch_risk(_make_diff(added=2), ["migrations/001_init.sql"])
    assert assessment.level == RiskLevel.HIGH
    assert any("migration" in r for r in assessment.reasons)


def test_high_risk_env_config_and_ci_workflow() -> None:
    for path in (".env", "apps/api/config.py", ".github/workflows/ci.yml", "pyproject.toml"):
        assessment = assess_patch_risk(_make_diff(added=1), [path])
        assert assessment.level == RiskLevel.HIGH
        assert any("env/config/CI" in r for r in assessment.reasons)


def test_high_risk_deletions_over_40() -> None:
    assessment = assess_patch_risk(_make_diff(added=0, deleted=41), ["src/billing.py"])
    assert assessment.level == RiskLevel.HIGH
    assert any("Deletes 41 lines" in r for r in assessment.reasons)


def test_high_risk_total_churn_over_120() -> None:
    assessment = assess_patch_risk(_make_diff(added=90, deleted=31), ["src/billing.py"])
    assert assessment.level == RiskLevel.HIGH
    assert any("121 total lines" in r for r in assessment.reasons)


def test_high_risk_more_than_3_files() -> None:
    assessment = assess_patch_risk(
        _make_diff(added=1),
        ["src/a.py", "src/b.py", "src/c.py", "src/d.py"],
    )
    assert assessment.level == RiskLevel.HIGH
    assert any("4 files" in r for r in assessment.reasons)
