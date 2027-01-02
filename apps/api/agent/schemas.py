from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent.policy import PolicySource
from retrieval.schemas import RetrievalDiagnostics

IsolationMode = Literal[
    "linux_isolated_nobody",
    "docker_container",
    "vercel_microvm",
    "linux_pid_netns",
    "linux_netns",
    "host_process",
]


class ModelTask(StrEnum):
    TRIAGE = "triage"
    PATCH = "patch"
    AUDIT = "audit"


class RiskLevel(StrEnum):
    LOW = "LOW"
    HIGH = "HIGH"


class RunStatus(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    VERIFIED = "VERIFIED"
    READY_FOR_PR = "READY_FOR_PR"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVING = "APPROVING"
    PR_OPENED = "PR_OPENED"
    REJECTED = "REJECTED"
    REPRODUCTION_FAILED = "REPRODUCTION_FAILED"
    NO_FAILURE = "NO_FAILURE"
    DEDUPLICATED = "DEDUPLICATED"
    FLAKY_TEST = "FLAKY_TEST"
    PATCH_FAILED = "PATCH_FAILED"
    MAX_RETRIES_EXCEEDED = "MAX_RETRIES_EXCEEDED"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    FAILED = "FAILED"


TERMINAL_OR_PAUSED_STATUSES = frozenset(
    {
        RunStatus.READY_FOR_PR,
        RunStatus.AWAITING_APPROVAL,
        RunStatus.PR_OPENED,
        RunStatus.REJECTED,
        RunStatus.REPRODUCTION_FAILED,
        RunStatus.NO_FAILURE,
        RunStatus.DEDUPLICATED,
        RunStatus.FLAKY_TEST,
        RunStatus.PATCH_FAILED,
        RunStatus.MAX_RETRIES_EXCEEDED,
        RunStatus.BUDGET_EXCEEDED,
        RunStatus.FAILED,
    }
)


_SEARCH_ALIASES = ("old_str", "old_code", "before")
_REPLACE_ALIASES = ("new_str", "new_code", "after")


def normalize_edit_aliases(data: Any) -> Any:
    """Normalize unambiguous small-model edit key aliases into search/replace."""
    if not isinstance(data, dict):
        return data
    updated = dict(data)
    if updated.get("search") is None:
        for alias in _SEARCH_ALIASES:
            val = updated.get(alias)
            if isinstance(val, str):
                updated["search"] = val
                updated.pop(alias, None)
                break
    if updated.get("replace") is None:
        for alias in _REPLACE_ALIASES:
            val = updated.get(alias)
            if isinstance(val, str):
                updated["replace"] = val
                updated.pop(alias, None)
                break
    return updated


class FailureReport(BaseModel):
    model_config = ConfigDict(frozen=True)

    fixture_id: str
    raw_trace: str
    test_command: list[str] = Field(default_factory=lambda: ["pytest", "-q"])
    failing_test_hint: str | None = None
    expected_exception_hint: str | None = None


class TriageResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    exception_type: str = Field(description="Primary exception class name, e.g. AssertionError.")
    error_message_snippet: str = Field(
        description="Short distinctive substring from the error message or assertion."
    )
    failing_test_id: str = Field(
        description="Pytest node ID of the failing test, e.g. tests/test_foo.py::test_bar."
    )
    suspected_files: list[str] = Field(
        description="Relative POSIX paths to likely buggy source files."
    )
    summary: str = Field(description="Concise one-sentence summary of the failure.")


class RetrievedFile(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str
    content: str
    score: float
    matched_symbols: list[str] = Field(default_factory=list)


class ReproductionResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    reproduced: bool
    exit_code: int
    matched_exception: bool
    matched_test_id: bool
    stdout: str
    stderr: str
    timed_out: bool
    reason: str
    flaky_checks_passed: int = 0
    deps_installed: list[str] | None = None
    deps_skipped: list[str] | None = None
    deps_binary_only: bool | None = None
    language: Literal["python", "node"] | None = None
    network_disabled: bool | None = None
    fs_isolated: bool | None = None
    isolation_mode: IsolationMode | None = None


class FileEdit(BaseModel):
    model_config = ConfigDict(frozen=True)

    @model_validator(mode="before")
    @classmethod
    def _normalize_aliases(cls, value: Any) -> Any:
        return normalize_edit_aliases(value)

    path: str = Field(description="Relative POSIX path of an existing non-test source file.")
    start_line: int | None = Field(
        default=None,
        ge=1,
        description="Optional 1-indexed start line hint matching the FILE: line numbers.",
    )
    end_line: int | None = Field(
        default=None,
        ge=1,
        description="Optional 1-indexed end line hint matching the FILE: line numbers.",
    )
    search: str | None = Field(
        default=None,
        description=(
            "Compact snippet (3-8 distinctive lines, no line-number prefixes) matching "
            "uniquely inside the target line range or file. Prefer search/replace over "
            "updated_content."
        ),
    )
    replace: str | None = Field(
        default=None,
        description="Replacement snippet for the matched search block.",
    )
    updated_content: str | None = Field(
        default=None,
        description=(
            "Legacy fallback: complete updated file content when search/replace is omitted."
        ),
    )


class PatchProposal(BaseModel):
    model_config = ConfigDict(frozen=True)

    rationale: str = Field(description="Brief root-cause explanation and summary of the fix.")
    edits: list[FileEdit] = Field(
        min_length=1,
        description="Minimal list of source file edits required to fix the failing test.",
    )


class PatchAttemptRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    attempt: int
    proposal: PatchProposal
    unified_diff: str
    verification_passed: bool
    verify_stdout: str
    verify_stderr: str
    timed_out: bool
    error: str | None = None
    regression_failed: bool = False
    regression_stdout: str = ""
    regression_stderr: str = ""


class VerificationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    passed: bool
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    regression_passed: bool | None = None
    regression_command: list[str] | None = None
    regression_exit_code: int | None = None
    regression_stdout: str = ""
    regression_stderr: str = ""
    regression_timed_out: bool = False
    regression_failed: bool = False
    verified_test_count: int | None = None
    unverified_report: bool = False


class RiskAssessment(BaseModel):
    model_config = ConfigDict(frozen=True)

    level: RiskLevel
    reasons: list[str] = Field(default_factory=list)
    files_touched: list[str] = Field(default_factory=list)
    lines_added: int = 0
    lines_deleted: int = 0
    total_changed_lines: int = 0


class PRResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    pr_url: str | None = None
    branch: str
    title: str
    body: str
    dry_run: bool
    reason: str | None = None
    bot_commit_sha: str | None = None


class LLMUsageRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    task: ModelTask
    provider: str
    model: str
    attempts: int
    input_tokens: int = 0
    output_tokens: int = 0
    latency_seconds: float = 0.0


class AuditLLMOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    approved: bool = Field(
        description="True only if the diff is minimal, safe, and free of regressions."
    )
    severity: Literal["LOW", "MEDIUM", "HIGH"] = Field(
        description="Overall risk severity identified during independent diff review."
    )
    findings: list[str] = Field(
        default_factory=list,
        description="Specific scope-creep, regression, edge-case, or security findings.",
    )


class AuditVerdict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    approved: bool
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    findings: list[str] = Field(default_factory=list)
    auditor_provider: str
    auditor_model: str
    skipped: bool = False
    skip_reason: str | None = None


class ProofReproduction(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    command: list[str]
    exit_code: int
    matched_exception: bool
    sandbox_provider: str
    network_disabled: bool = True
    flaky_checks_passed: int
    deps_installed: list[str] | None = None
    deps_skipped: list[str] | None = None
    deps_binary_only: bool | None = None
    language: Literal["python", "node"] | None = None
    fs_isolated: bool | None = None
    isolation_mode: IsolationMode | None = None
    regression_command: list[str] | None = None
    regression_passed: bool | None = None
    verified_test_count: int | None = None


class ProofVerification(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    command: list[str]
    exit_code: int
    diff_sha256: str
    files_touched: list[str]
    lines_added: int
    lines_deleted: int


class ProofPolicy(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: PolicySource
    policy_sha256: str
    risk_level: RiskLevel
    risk_reasons: list[str] = Field(default_factory=list)


class ProofBudget(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    steps_used: int
    max_steps: int
    patch_attempts: int
    elapsed_seconds: float
    total_input_tokens: int
    total_output_tokens: int
    estimated_cost_usd: float


class ProofSignature(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    algorithm: Literal["ed25519"] = "ed25519"
    key_id: str
    public_key: str
    signature: str
    signed_at: str


class ProofBundle(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    bundle_version: str = "1.0"
    bundle_sha256: str
    reproduction: ProofReproduction
    verification: ProofVerification
    policy: ProofPolicy
    audit: AuditVerdict
    budget: ProofBudget
    signature: ProofSignature | None = None


class AgentRunResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    fixture_id: str
    status: RunStatus
    steps: int
    patch_attempts: int
    elapsed_seconds: float
    triage: TriageResult | None = None
    reproduction: ReproductionResult | None = None
    final_diff: str = ""
    patched_files: dict[str, str] = Field(default_factory=dict)
    verification: VerificationResult | None = None
    audit_verdict: AuditVerdict | None = None
    risk_assessment: RiskAssessment | None = None
    proof_bundle: ProofBundle | None = None
    policy_source: PolicySource = "defaults"
    history: list[PatchAttemptRecord] = Field(default_factory=list)
    usage: list[LLMUsageRecord] = Field(default_factory=list)
    retrieval_diagnostics: RetrievalDiagnostics | None = None
    abort_reason: str | None = None
