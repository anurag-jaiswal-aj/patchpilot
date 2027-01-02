from __future__ import annotations

import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from agent.auditor import audit_patch
from agent.languages import (
    LanguageAdapter,
    detect_language,
    get_language_adapter,
    is_any_test_path,
    is_node_protected_config,
    is_runner_shadowing_path,
    resolve_npm_test_command,
    shadowed_stdlib_or_package_name,
    validate_test_command,
)
from agent.patcher import build_unified_diff
from agent.policy import (
    LoadedPolicy,
    RepoPolicy,
    is_policy_file,
    load_policy_from_workspace,
    matches_any_glob,
    normalize_policy_path,
)
from agent.risk_gate import assess_patch_risk
from agent.router import StructuredLLMClient
from agent.schemas import (
    AuditVerdict,
    FailureReport,
    LLMUsageRecord,
    ProofBundle,
    ReproductionResult,
    RiskAssessment,
    RiskLevel,
    VerificationResult,
)
from agent.test_reports import (
    TestReportSummary,
    detect_report_format,
    verify_test_report_parity,
)
from integrations.proof_bundle import build_proof_bundle
from sandbox.base import ExecutionResult, SandboxPathError, SandboxProvider
from sandbox.docker_impl import validate_relative_path

GradeVerdict = Literal["CHECKS_PASSED", "NEEDS_APPROVAL", "REJECTED"]

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class ExternalPatchError(ValueError):
    """Raised when an external unified diff fails tamper, policy, or apply checks."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class _ParsedHunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: tuple[str, ...]


@dataclass(frozen=True)
class _ParsedFileDiff:
    old_path: str
    new_path: str
    hunks: tuple[_ParsedHunk, ...]


class GradeResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    verdict: GradeVerdict
    status: str
    reasons: list[str] = Field(default_factory=list)
    targeted_passed: bool
    regression_passed: bool | None = None
    unverified_report: bool = False
    files_touched: list[str] = Field(default_factory=list)
    risk_assessment: RiskAssessment | None = None
    audit_verdict: AuditVerdict | None = None
    proof_bundle: ProofBundle | None = None
    diagnostic_logs: dict[str, str] = Field(default_factory=dict)


def _build_diagnostic_logs(
    *,
    repro: ExecutionResult | None = None,
    verify: ExecutionResult | None = None,
    regression_stdout: str = "",
    regression_stderr: str = "",
) -> dict[str, str]:
    streams: tuple[tuple[str, str], ...] = (
        ("reproduction.stdout", repro.stdout if repro is not None else ""),
        ("reproduction.stderr", repro.stderr if repro is not None else ""),
        ("verification.stdout", verify.stdout if verify is not None else ""),
        ("verification.stderr", verify.stderr if verify is not None else ""),
        ("regression.stdout", regression_stdout),
        ("regression.stderr", regression_stderr),
    )
    logs: dict[str, str] = {}
    for key, text in streams:
        cleaned = text.strip()
        if cleaned:
            tail = "\n".join(cleaned.splitlines()[-25:])
            logs[key] = tail[-4000:]
    return logs


def _strip_diff_prefix(raw: str) -> str:
    cleaned = raw.strip().split("\t", 1)[0]
    if cleaned == "/dev/null":
        return cleaned
    if cleaned.startswith(("a/", "b/")):
        return cleaned[2:]
    return cleaned


def _parse_unified_diff(patch_diff: str) -> list[_ParsedFileDiff]:
    text = patch_diff.replace("\r\n", "\n")
    raw_lines = text.splitlines()
    files: list[_ParsedFileDiff] = []
    idx = 0
    total = len(raw_lines)

    while idx < total:
        line = raw_lines[idx]
        if not line.startswith("--- "):
            idx += 1
            continue
        if idx + 1 >= total or not raw_lines[idx + 1].startswith("+++ "):
            raise ExternalPatchError("PATCH_APPLY_FAILED", "Malformed unified diff header")
        old_path = _strip_diff_prefix(raw_lines[idx][4:])
        new_path = _strip_diff_prefix(raw_lines[idx + 1][4:])
        idx += 2

        hunks: list[_ParsedHunk] = []
        while idx < total and raw_lines[idx].startswith("@@ "):
            match = _HUNK_HEADER_RE.match(raw_lines[idx])
            if match is None:
                raise ExternalPatchError(
                    "PATCH_APPLY_FAILED",
                    f"Malformed hunk header: {raw_lines[idx]!r}",
                )
            old_start = int(match.group(1))
            old_count = int(match.group(2)) if match.group(2) is not None else 1
            new_start = int(match.group(3))
            new_count = int(match.group(4)) if match.group(4) is not None else 1
            idx += 1

            hunk_lines: list[str] = []
            old_seen = 0
            new_seen = 0
            while idx < total and (old_seen < old_count or new_seen < new_count):
                hline = raw_lines[idx]
                if hline.startswith("\\ No newline at end of file"):
                    idx += 1
                    continue
                if hline.startswith(" "):
                    hunk_lines.append(hline)
                    old_seen += 1
                    new_seen += 1
                elif hline.startswith("-"):
                    hunk_lines.append(hline)
                    old_seen += 1
                elif hline.startswith("+"):
                    hunk_lines.append(hline)
                    new_seen += 1
                else:
                    raise ExternalPatchError(
                        "PATCH_APPLY_FAILED",
                        f"Unexpected line inside hunk: {hline!r}",
                    )
                idx += 1
            if old_seen != old_count or new_seen != new_count:
                raise ExternalPatchError(
                    "PATCH_APPLY_FAILED",
                    f"Hunk line count mismatch for {new_path or old_path}",
                )
            # Consume optional trailing "\ No newline" marker.
            while idx < total and raw_lines[idx].startswith("\\ No newline at end of file"):
                idx += 1
            hunks.append(
                _ParsedHunk(
                    old_start=old_start,
                    old_count=old_count,
                    new_start=new_start,
                    new_count=new_count,
                    lines=tuple(hunk_lines),
                )
            )
        files.append(_ParsedFileDiff(old_path=old_path, new_path=new_path, hunks=tuple(hunks)))

    if not files:
        raise ExternalPatchError(
            "PATCH_APPLY_FAILED", "Unified diff contains no valid file patches"
        )
    return files


def _validate_target_path(
    raw_path: str,
    adapter: LanguageAdapter,
    policy: RepoPolicy,
) -> str:
    try:
        rel_path = validate_relative_path(raw_path)
    except SandboxPathError as exc:
        raise ExternalPatchError(
            "TAMPER_DETECTED", f"Unsafe path traversal in external diff: {raw_path!r}"
        ) from exc

    normalized = normalize_policy_path(rel_path.as_posix())
    if is_policy_file(normalized):
        raise ExternalPatchError(
            "TAMPER_DETECTED",
            f"Refusing external edit to policy file: {normalized}",
        )
    if adapter.is_test_file(normalized):
        raise ExternalPatchError(
            "TAMPER_DETECTED",
            f"Refusing external edit to test file: {normalized}",
        )
    if is_runner_shadowing_path(normalized):
        raise ExternalPatchError(
            "TAMPER_DETECTED",
            f"Refusing external edit to runner-shadowing file: {normalized}",
        )
    if adapter.is_protected_config(normalized):
        raise ExternalPatchError(
            "TAMPER_DETECTED",
            f"Refusing external edit to protected config file: {normalized}",
        )
    if policy.forbidden_paths:
        matched = matches_any_glob(normalized, policy.forbidden_paths)
        if matched is not None:
            raise ExternalPatchError(
                "POLICY_VIOLATION",
                f"External diff touches forbidden path {normalized} (matched {matched})",
            )
    return normalized


def _apply_hunks(original: str, hunks: Sequence[_ParsedHunk], path: str) -> str:
    orig_lines = original.splitlines(keepends=True)
    had_trailing_newline = original.endswith("\n")
    newline = "\r\n" if "\r\n" in original else "\n"
    result_lines: list[str] = []
    cursor = 0

    for hunk in hunks:
        start_idx = max(0, hunk.old_start - 1) if hunk.old_count > 0 else hunk.old_start
        if start_idx < cursor or start_idx > len(orig_lines):
            raise ExternalPatchError(
                "PATCH_APPLY_FAILED",
                f"Hunk out of bounds at line {hunk.old_start} in {path}",
            )
        result_lines.extend(orig_lines[cursor:start_idx])
        pos = start_idx
        for hline in hunk.lines:
            prefix = hline[0]
            body = hline[1:]
            if prefix in (" ", "-"):
                if pos >= len(orig_lines):
                    raise ExternalPatchError(
                        "PATCH_APPLY_FAILED",
                        f"Hunk context exceeded EOF in {path}",
                    )
                actual = orig_lines[pos].rstrip("\r\n")
                if actual != body:
                    raise ExternalPatchError(
                        "PATCH_APPLY_FAILED",
                        f"Context mismatch at line {pos + 1} in {path}: "
                        f"expected {body!r}, found {actual!r}",
                    )
                if prefix == " ":
                    result_lines.append(orig_lines[pos])
                pos += 1
            elif prefix == "+":
                result_lines.append(body + newline)
        cursor = pos

    result_lines.extend(orig_lines[cursor:])
    updated = "".join(result_lines)
    if (
        orig_lines
        and not had_trailing_newline
        and updated.endswith(newline)
        and hunks
        and hunks[-1].old_start + hunks[-1].old_count - 1 < len(orig_lines)
    ):
        updated = updated[: -len(newline)]
    return updated


def apply_external_unified_diff(
    workspace_files: Mapping[str, str],
    patch_diff: str,
    adapter: LanguageAdapter,
    policy: RepoPolicy,
    *,
    allow_new_files: bool = False,
) -> tuple[dict[str, str], str, list[str]]:
    """Validate and apply a unified diff strictly in memory."""
    parsed_files = _parse_unified_diff(patch_diff)
    patched_files: dict[str, str] = {}
    touched: list[str] = []

    for fdiff in parsed_files:
        if fdiff.new_path == "/dev/null":
            target = _validate_target_path(fdiff.old_path, adapter, policy)
            raise ExternalPatchError(
                "POLICY_VIOLATION",
                f"Refusing file deletion in external diff: {target}",
            )
        if fdiff.old_path == "/dev/null":
            target = _validate_target_path(fdiff.new_path, adapter, policy)
            if not allow_new_files:
                raise ExternalPatchError(
                    "POLICY_VIOLATION",
                    f"Refusing new file creation in external diff: {target}",
                )
            if (
                is_any_test_path(target)
                or is_node_protected_config(target)
                or PurePosixPath(target).name.lower() == "pyproject.toml"
            ):
                raise ExternalPatchError(
                    "TAMPER_DETECTED",
                    f"Refusing new protected/test file in external diff: {target}",
                )
            if target in workspace_files:
                raise ExternalPatchError(
                    "PATCH_APPLY_FAILED",
                    f"New file already exists in workspace: {target}",
                )
            patched_files[target] = (
                _apply_hunks("", fdiff.hunks, target) if fdiff.hunks else ""
            )
            if target not in touched:
                touched.append(target)
            continue
        old_target = _validate_target_path(fdiff.old_path, adapter, policy)
        new_target = _validate_target_path(fdiff.new_path, adapter, policy)
        if old_target != new_target:
            raise ExternalPatchError(
                "POLICY_VIOLATION",
                f"Refusing file rename in external diff: {old_target} -> {new_target}",
            )
        if old_target not in workspace_files:
            raise ExternalPatchError(
                "PATCH_APPLY_FAILED",
                f"Target file not found in workspace: {old_target}",
            )
        base_content = patched_files.get(old_target, workspace_files[old_target])
        patched_files[old_target] = _apply_hunks(base_content, fdiff.hunks, old_target)
        if old_target not in touched:
            touched.append(old_target)

    if len(touched) > policy.max_files_touched:
        raise ExternalPatchError(
            "POLICY_VIOLATION",
            f"External diff touches {len(touched)} files (> {policy.max_files_touched} limit)",
        )

    canonical_diff = build_unified_diff(workspace_files, patched_files)
    lines_changed = sum(
        1
        for line in canonical_diff.splitlines()
        if line.startswith(("+", "-")) and not line.startswith(("+++ ", "--- "))
    )
    if lines_changed > policy.max_lines_changed:
        raise ExternalPatchError(
            "POLICY_VIOLATION",
            f"External diff changes {lines_changed} lines (> {policy.max_lines_changed} limit)",
        )

    return patched_files, canonical_diff, sorted(touched)


def _resolve_grade_commands(
    workspace_files: Mapping[str, str],
    test_command: Sequence[str] | str,
    regression_command: Sequence[str] | str | None,
    loaded_policy: LoadedPolicy,
) -> tuple[list[str], list[str] | None]:
    test_cmd = resolve_npm_test_command(validate_test_command(test_command), workspace_files)
    reg_cmd: list[str] | None = None
    if regression_command is not None:
        if isinstance(regression_command, str):
            if regression_command.strip():
                reg_cmd = validate_test_command(regression_command)
        elif list(regression_command):
            reg_cmd = validate_test_command(regression_command)
    elif loaded_policy.policy.regression_command:
        reg_cmd = validate_test_command(loaded_policy.policy.regression_command)
    if reg_cmd is not None:
        reg_cmd = resolve_npm_test_command(reg_cmd, workspace_files)
    return test_cmd, reg_cmd


def _run_grade_checks(
    *,
    started: float,
    workspace_files: Mapping[str, str],
    merged_workspace: Mapping[str, str],
    canonical_diff: str,
    files_touched: list[str],
    test_cmd: list[str],
    reg_cmd: list[str] | None,
    adapter: LanguageAdapter,
    loaded_policy: LoadedPolicy,
    sandbox: SandboxProvider,
    sandbox_provider_name: str,
    router: StructuredLLMClient | None,
    flaky_check: bool,
    allow_passing_baseline: bool,
    signing_private_key: str | None,
    timeout_seconds: int,
    max_steps: int,
    network_disabled: bool,
    extra_risk_reasons: Sequence[str] = (),
    pass_notes: Sequence[str] = (),
) -> GradeResult:
    # 1. Reproduce baseline bug (or allow passing baseline for standard feature/refactor PRs).
    repro_1 = sandbox.run(workspace_files, test_cmd, timeout_seconds=timeout_seconds)
    if repro_1.timed_out:
        return GradeResult(
            verdict="REJECTED",
            status="REPRODUCTION_FAILED",
            reasons=["Baseline test command timed out during reproduction"],
            targeted_passed=False,
            regression_passed=None,
            files_touched=files_touched,
            diagnostic_logs=_build_diagnostic_logs(repro=repro_1),
        )

    baseline_passed = repro_1.exit_code == 0
    if baseline_passed and not allow_passing_baseline:
        return GradeResult(
            verdict="REJECTED",
            status="REPRODUCTION_FAILED",
            reasons=[
                "Baseline test command already passes; refusing to grade patch without failure"
            ],
            targeted_passed=False,
            regression_passed=None,
            files_touched=files_touched,
            diagnostic_logs=_build_diagnostic_logs(repro=repro_1),
        )

    flaky_checks_passed = 0 if baseline_passed else 1
    if not baseline_passed:
        required_checks = 2 if (flaky_check or loaded_policy.policy.flaky_check_runs >= 2) else 1
        if required_checks >= 2:
            repro_2 = sandbox.run(workspace_files, test_cmd, timeout_seconds=timeout_seconds)
            if repro_2.timed_out or repro_2.exit_code == 0:
                return GradeResult(
                    verdict="REJECTED",
                    status="FLAKY_TEST",
                    reasons=["Baseline test did not fail consistently on 2nd run (flaky)"],
                    targeted_passed=False,
                    regression_passed=None,
                    files_touched=files_touched,
                    diagnostic_logs=_build_diagnostic_logs(repro=repro_2),
                )
            flaky_checks_passed = 2

    effective_net_disabled = (
        repro_1.network_disabled if repro_1.network_disabled is not None else network_disabled
    )
    reproduction = ReproductionResult(
        reproduced=not baseline_passed,
        exit_code=repro_1.exit_code,
        matched_exception=not baseline_passed,
        matched_test_id=not baseline_passed,
        stdout=repro_1.stdout,
        stderr=repro_1.stderr,
        timed_out=False,
        reason=(
            "Baseline already passing (feature/refactor PR mode)"
            if baseline_passed
            else "Baseline failure reproduced"
        ),
        flaky_checks_passed=flaky_checks_passed,
        deps_installed=list(repro_1.deps_installed) if repro_1.deps_installed else None,
        deps_skipped=list(repro_1.deps_skipped) if repro_1.deps_skipped else None,
        deps_binary_only=repro_1.deps_binary_only,
        language=repro_1.language or adapter.language,
        network_disabled=effective_net_disabled,
        isolation_mode=repro_1.isolation_mode,
        fs_isolated=repro_1.fs_isolated,
    )

    # 2. Verify targeted test + optional full-suite regression command on patched workspace.
    base_report = repro_1.test_report
    targeted_format = detect_report_format(test_cmd)
    reg_format = detect_report_format(reg_cmd) if reg_cmd is not None else None
    unverified_report = (targeted_format is None) or (
        reg_cmd is not None and reg_cmd != test_cmd and reg_format is None
    )

    base_reg_report: TestReportSummary | None = None
    if allow_passing_baseline and reg_cmd is not None and reg_cmd != test_cmd:
        base_reg_res = sandbox.run(workspace_files, reg_cmd, timeout_seconds=timeout_seconds)
        base_reg_report = base_reg_res.test_report

    if merged_workspace is workspace_files or not canonical_diff:
        verify_res = repro_1
    else:
        verify_res = sandbox.run(merged_workspace, test_cmd, timeout_seconds=timeout_seconds)
    targeted_exit_ok = verify_res.exit_code == 0 and not verify_res.timed_out
    parity_status: str | None = None
    parity_reasons: list[str] = []

    if targeted_exit_ok and (targeted_format is not None or verify_res.report_missing):
        if verify_res.report_missing or verify_res.test_report is None:
            targeted_passed = False
            parity_status = "REPORT_MISSING"
            parity_reasons = [
                "Missing or malformed structured test report "
                "(exit code alone is not proof that tests ran)"
            ]
        else:
            parity_ok, p_reasons = verify_test_report_parity(
                base_report,
                verify_res.test_report,
                require_baseline_failure=not allow_passing_baseline,
                strict_skip_count=True,
            )
            targeted_passed = parity_ok
            if not parity_ok:
                parity_status = "TEST_PARITY_FAILED"
                parity_reasons = p_reasons
    else:
        targeted_passed = targeted_exit_ok

    regression_passed: bool | None = None
    reg_exit: int | None = None
    reg_stdout = ""
    reg_stderr = ""
    reg_timed_out = False
    regression_failed = False
    reg_parity_status: str | None = None
    reg_parity_reasons: list[str] = []
    verified_test_count: int | None = (
        verify_res.test_report.passed
        if (targeted_passed and verify_res.test_report is not None)
        else None
    )

    if targeted_passed and reg_cmd is not None:
        if reg_cmd == test_cmd:
            regression_passed = True
            reg_exit = 0
        else:
            reg_res = sandbox.run(merged_workspace, reg_cmd, timeout_seconds=timeout_seconds)
            reg_exit = reg_res.exit_code
            reg_stdout = reg_res.stdout
            reg_stderr = reg_res.stderr
            reg_timed_out = reg_res.timed_out
            reg_exit_ok = reg_res.exit_code == 0 and not reg_res.timed_out
            if reg_exit_ok and (reg_format is not None or reg_res.report_missing):
                if reg_res.report_missing or reg_res.test_report is None:
                    regression_passed = False
                    reg_parity_status = "REPORT_MISSING"
                    reg_parity_reasons = [
                        "Stage 2 regression run missing or malformed structured test report"
                    ]
                else:
                    reg_ok, r_reasons = verify_test_report_parity(
                        base_reg_report if base_reg_report is not None else base_report,
                        reg_res.test_report,
                        require_baseline_failure=(
                            base_reg_report is None and not allow_passing_baseline
                        ),
                        strict_skip_count=(base_reg_report is not None),
                    )
                    regression_passed = reg_ok
                    if not reg_ok:
                        reg_parity_status = "TEST_PARITY_FAILED"
                        reg_parity_reasons = r_reasons
                    else:
                        verified_test_count = reg_res.test_report.passed
            else:
                regression_passed = reg_exit_ok
            regression_failed = not regression_passed

    overall_passed = targeted_passed and (regression_passed is not False)
    verification = VerificationResult(
        passed=overall_passed,
        exit_code=verify_res.exit_code,
        stdout=verify_res.stdout,
        stderr=verify_res.stderr,
        timed_out=verify_res.timed_out,
        regression_passed=regression_passed,
        regression_command=reg_cmd,
        regression_exit_code=reg_exit,
        regression_stdout=reg_stdout,
        regression_stderr=reg_stderr,
        regression_timed_out=reg_timed_out,
        regression_failed=regression_failed,
        verified_test_count=verified_test_count,
        unverified_report=unverified_report,
    )

    # 3. Optional independent cross-model audit + deterministic risk gate.
    usage: list[LLMUsageRecord] = []
    if canonical_diff and router is not None and loaded_policy.policy.enable_cross_model_audit:
        report = FailureReport(
            fixture_id="external_patch",
            raw_trace=(repro_1.stdout + "\n" + repro_1.stderr).strip(),
            test_command=test_cmd,
        )
        audit_verdict, audit_usage = audit_patch(
            router=router,
            report=report,
            triage=None,
            reproduction=reproduction,
            unified_diff=canonical_diff,
            usage=usage,
            language_name=adapter.display_name,
        )
        if audit_usage is not None:
            usage.append(audit_usage)
    else:
        skip_reason = (
            "No changes inside target working directory"
            if not canonical_diff
            else (
                "Cross-model audit disabled by policy"
                if not loaded_policy.policy.enable_cross_model_audit
                else "No LLM auditor configured for grade-patch"
            )
        )
        audit_verdict = AuditVerdict(
            approved=True,
            severity="LOW",
            findings=[],
            auditor_provider="none",
            auditor_model="none",
            skipped=True,
            skip_reason=skip_reason,
        )

    risk = assess_patch_risk(
        canonical_diff,
        files_touched,
        policy=loaded_policy.policy,
        policy_warnings=loaded_policy.warnings,
        extra_reasons=extra_risk_reasons,
        audit_verdict=audit_verdict,
        unverified_report=unverified_report,
    )
    bundle = build_proof_bundle(
        repro_command=test_cmd,
        verify_command=test_cmd,
        reproduction=reproduction,
        verification=verification,
        unified_diff=canonical_diff,
        loaded_policy=loaded_policy,
        risk_assessment=risk,
        audit_verdict=audit_verdict,
        steps_used=max_steps,
        max_steps=max_steps,
        patch_attempts=1 if canonical_diff else 0,
        elapsed_seconds=max(0.0, time.monotonic() - started),
        usage=usage,
        sandbox_provider=sandbox_provider_name,
        network_disabled=effective_net_disabled,
        signing_private_key=signing_private_key,
    )

    if not targeted_passed:
        diag = _build_diagnostic_logs(repro=repro_1, verify=verify_res)
        if parity_status is not None:
            return GradeResult(
                verdict="REJECTED",
                status=parity_status,
                reasons=parity_reasons,
                targeted_passed=False,
                regression_passed=None,
                unverified_report=unverified_report,
                files_touched=files_touched,
                risk_assessment=risk,
                audit_verdict=audit_verdict,
                proof_bundle=bundle,
                diagnostic_logs=diag,
            )
        return GradeResult(
            verdict="REJECTED",
            status="VERIFICATION_FAILED",
            reasons=[
                f"Targeted test failed (exit={verify_res.exit_code}, "
                f"timed_out={verify_res.timed_out})"
            ],
            targeted_passed=False,
            regression_passed=None,
            unverified_report=unverified_report,
            files_touched=files_touched,
            risk_assessment=risk,
            audit_verdict=audit_verdict,
            proof_bundle=bundle,
            diagnostic_logs=diag,
        )

    if regression_failed:
        diag = _build_diagnostic_logs(
            repro=repro_1,
            verify=verify_res,
            regression_stdout=reg_stdout,
            regression_stderr=reg_stderr,
        )
        if reg_parity_status is not None:
            return GradeResult(
                verdict="REJECTED",
                status=reg_parity_status,
                reasons=reg_parity_reasons,
                targeted_passed=True,
                regression_passed=False,
                unverified_report=unverified_report,
                files_touched=files_touched,
                risk_assessment=risk,
                audit_verdict=audit_verdict,
                proof_bundle=bundle,
                diagnostic_logs=diag,
            )
        return GradeResult(
            verdict="REJECTED",
            status="REGRESSION_FAILED",
            reasons=[
                f"Targeted test passed, but full-suite regression failed "
                f"(exit={reg_exit}, timed_out={reg_timed_out})"
            ],
            targeted_passed=True,
            regression_passed=False,
            unverified_report=unverified_report,
            files_touched=files_touched,
            risk_assessment=risk,
            audit_verdict=audit_verdict,
            proof_bundle=bundle,
            diagnostic_logs=diag,
        )

    if risk.level == RiskLevel.HIGH:
        return GradeResult(
            verdict="NEEDS_APPROVAL",
            status="NEEDS_APPROVAL",
            reasons=list(risk.reasons),
            targeted_passed=True,
            regression_passed=regression_passed,
            unverified_report=unverified_report,
            files_touched=files_touched,
            risk_assessment=risk,
            audit_verdict=audit_verdict,
            proof_bundle=bundle,
        )

    return GradeResult(
        verdict="CHECKS_PASSED",
        status="CHECKS_PASSED",
        reasons=list(pass_notes),
        targeted_passed=True,
        regression_passed=regression_passed,
        unverified_report=unverified_report,
        files_touched=files_touched,
        risk_assessment=risk,
        audit_verdict=audit_verdict,
        proof_bundle=bundle,
    )


def grade_baseline_only(
    *,
    workspace_files: Mapping[str, str],
    test_command: Sequence[str] | str,
    regression_command: Sequence[str] | str | None = None,
    sandbox: SandboxProvider,
    sandbox_provider_name: str = "docker",
    policy_override: LoadedPolicy | None = None,
    signing_private_key: str | None = None,
    timeout_seconds: int = 60,
    max_steps: int = 6,
    network_disabled: bool = True,
    extra_risk_reasons: Sequence[str] = (),
    notes: Sequence[str] = (),
) -> GradeResult:
    """Verify baseline suite when a PR touches zero files inside working-directory."""
    started = time.monotonic()
    loaded_policy = policy_override or load_policy_from_workspace(workspace_files)
    test_cmd, reg_cmd = _resolve_grade_commands(
        workspace_files, test_command, regression_command, loaded_policy
    )
    adapter = get_language_adapter(detect_language(workspace_files, test_cmd))
    return _run_grade_checks(
        started=started,
        workspace_files=workspace_files,
        merged_workspace=workspace_files,
        canonical_diff="",
        files_touched=[],
        test_cmd=test_cmd,
        reg_cmd=reg_cmd,
        adapter=adapter,
        loaded_policy=loaded_policy,
        sandbox=sandbox,
        sandbox_provider_name=sandbox_provider_name,
        router=None,
        flaky_check=False,
        allow_passing_baseline=True,
        signing_private_key=signing_private_key,
        timeout_seconds=timeout_seconds,
        max_steps=max_steps,
        network_disabled=network_disabled,
        extra_risk_reasons=extra_risk_reasons,
        pass_notes=notes,
    )


def grade_external_patch(
    *,
    workspace_files: Mapping[str, str],
    patch_diff: str,
    test_command: Sequence[str] | str,
    regression_command: Sequence[str] | str | None = None,
    sandbox: SandboxProvider,
    sandbox_provider_name: str = "docker",
    policy_override: LoadedPolicy | None = None,
    router: StructuredLLMClient | None = None,
    flaky_check: bool = True,
    allow_passing_baseline: bool = False,
    allow_new_files: bool = False,
    extra_risk_reasons: Sequence[str] = (),
    signing_private_key: str | None = None,
    timeout_seconds: int = 60,
    max_steps: int = 6,
    network_disabled: bool = True,
) -> GradeResult:
    """Deterministically verify, audit, risk-gate, and seal an external patch diff."""
    started = time.monotonic()
    loaded_policy = policy_override or load_policy_from_workspace(workspace_files)
    test_cmd, reg_cmd = _resolve_grade_commands(
        workspace_files, test_command, regression_command, loaded_policy
    )
    adapter = get_language_adapter(detect_language(workspace_files, test_cmd))

    # 1. Validate & apply external diff strictly BEFORE running untrusted patched code.
    try:
        patched_files, canonical_diff, files_touched = apply_external_unified_diff(
            workspace_files,
            patch_diff,
            adapter,
            loaded_policy.policy,
            allow_new_files=allow_new_files,
        )
    except ExternalPatchError as exc:
        return GradeResult(
            verdict="REJECTED",
            status=exc.code,
            reasons=[str(exc)],
            targeted_passed=False,
            regression_passed=None,
        )

    merged_workspace = dict(workspace_files)
    merged_workspace.update(patched_files)
    combined_extra = list(extra_risk_reasons)
    for rel_path in files_touched:
        if rel_path not in workspace_files:
            shadowed_mod = shadowed_stdlib_or_package_name(rel_path)
            if shadowed_mod is not None:
                reason = (
                    f"SHADOWS_STDLIB_OR_PACKAGE: New module '{rel_path}' shadows "
                    f"stdlib or installed package '{shadowed_mod}'"
                )
                if reason not in combined_extra:
                    combined_extra.append(reason)
    return _run_grade_checks(
        started=started,
        workspace_files=workspace_files,
        merged_workspace=merged_workspace,
        canonical_diff=canonical_diff,
        files_touched=files_touched,
        test_cmd=test_cmd,
        reg_cmd=reg_cmd,
        adapter=adapter,
        loaded_policy=loaded_policy,
        sandbox=sandbox,
        sandbox_provider_name=sandbox_provider_name,
        router=router,
        flaky_check=flaky_check,
        allow_passing_baseline=allow_passing_baseline,
        signing_private_key=signing_private_key,
        timeout_seconds=timeout_seconds,
        max_steps=max_steps,
        network_disabled=network_disabled,
        extra_risk_reasons=combined_extra,
    )
