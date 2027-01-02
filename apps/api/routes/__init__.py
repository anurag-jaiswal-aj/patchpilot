from __future__ import annotations

from routes.health import build_health_router
from routes.metrics import build_metrics_router
from routes.runs import build_runs_router

__all__ = [
    "build_health_router",
    "build_metrics_router",
    "build_runs_router",
]
