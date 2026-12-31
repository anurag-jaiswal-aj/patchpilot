from __future__ import annotations

from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "AgentRunResult": ("agent.schemas", "AgentRunResult"),
    "BudgetConfig": ("agent.graph", "BudgetConfig"),
    "BudgetExceededError": ("agent.router", "BudgetExceededError"),
    "FailureReport": ("agent.schemas", "FailureReport"),
    "FileEdit": ("agent.schemas", "FileEdit"),
    "LLMResponse": ("agent.router", "LLMResponse"),
    "LLMRouter": ("agent.router", "LLMRouter"),
    "ModelTask": ("agent.schemas", "ModelTask"),
    "PRResult": ("agent.schemas", "PRResult"),
    "PatchProposal": ("agent.schemas", "PatchProposal"),
    "RiskAssessment": ("agent.schemas", "RiskAssessment"),
    "RiskLevel": ("agent.schemas", "RiskLevel"),
    "RouterError": ("agent.router", "RouterError"),
    "RunStatus": ("agent.schemas", "RunStatus"),
    "TokenBucketRateLimiter": ("agent.router", "TokenBucketRateLimiter"),
    "TriageResult": ("agent.schemas", "TriageResult"),
    "assess_patch_risk": ("agent.risk_gate", "assess_patch_risk"),
    "build_graph": ("agent.graph", "build_graph"),
    "run_remediation": ("agent.graph", "run_remediation"),
    "validate_patch_edits": ("agent.graph", "validate_patch_edits"),
}

__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    module = __import__(module_name, fromlist=[attr_name])
    return getattr(module, attr_name)
