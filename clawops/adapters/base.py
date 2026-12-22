"""Shared schemas and exceptions for ClawOps Tier-0 adapters."""

from __future__ import annotations

from enum import Enum
import json
import time
from typing import Any

import httpx
from pydantic import BaseModel, Field

DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap against runaway / zip-bomb replies


def bounded_get_json(
    client: httpx.Client,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    total_deadline_s: float = 10.0,
) -> tuple[int, Any]:
    """Perform a GET with `Accept-Encoding: identity`, a hard byte cap, and a total wall-clock deadline."""
    merged_headers = {"Accept-Encoding": "identity", **(headers or {})}
    deadline = time.monotonic() + total_deadline_s
    with client.stream("GET", url, headers=merged_headers) as resp:
        if resp.status_code >= 400:
            return resp.status_code, None
        buf = bytearray()
        for chunk in resp.iter_bytes(16384):
            if time.monotonic() > deadline:
                raise httpx.ReadTimeout(f"Response exceeded total deadline ({total_deadline_s}s)")
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError(f"Response exceeded max byte cap ({max_bytes} bytes)")
        return resp.status_code, json.loads(buf.decode("utf-8", errors="replace"))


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
