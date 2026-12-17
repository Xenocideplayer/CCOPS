"""Shared schemas and exceptions for ClawOps Tier-0 adapters."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class HealthStatus(str, Enum):
    """Normalized health state across all infrastructure targets."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class MutationRefusedError(PermissionError):
    """Raised when code attempts a write/mutation against a non-allowlisted target."""


class TargetHealth(BaseModel):
    """Normalized Tier-0 telemetry snapshot for a single target."""

    target_id: str
    source: str
    status: HealthStatus
    summary: str
    metrics: dict[str, float | int | str | bool] = Field(default_factory=dict)
    logs: list[str] = Field(default_factory=list)
    pending_updates: int = 0
    details: dict[str, Any] = Field(default_factory=dict)

    @property
    def is_anomalous(self) -> bool:
        return self.status in (HealthStatus.DEGRADED, HealthStatus.CRITICAL) or bool(self.logs)
