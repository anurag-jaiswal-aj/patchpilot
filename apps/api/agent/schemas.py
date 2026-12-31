from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from retrieval.schemas import RetrievalDiagnostics


class ModelTask(StrEnum):
    TRIAGE = "triage"
    PATCH = "patch"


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
        RunStatus.PATCH_FAILED,
        RunStatus.MAX_RETRIES_EXCEEDED,
        RunStatus.BUDGET_EXCEEDED,
        RunStatus.FAILED,
    }
)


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


class FileEdit(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: str = Field(description="Relative POSIX path of an existing non-test source file.")
    updated_content: str = Field(description="Complete updated file content.")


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


class VerificationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    passed: bool
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool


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


class LLMUsageRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    task: ModelTask
    provider: str
    model: str
    attempts: int
    input_tokens: int = 0
    output_tokens: int = 0
    latency_seconds: float = 0.0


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
    risk_assessment: RiskAssessment | None = None
    history: list[PatchAttemptRecord] = Field(default_factory=list)
    usage: list[LLMUsageRecord] = Field(default_factory=list)
    retrieval_diagnostics: RetrievalDiagnostics | None = None
    abort_reason: str | None = None
