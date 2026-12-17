"""Read-only UniFi Controller Dual-WAN telemetry adapter."""

from __future__ import annotations

import os
from enum import Enum
from typing import Any

import httpx

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.config import UnifiTargetConfig


class WanState(str, Enum):
    """Dual-WAN operational state for update/maintenance gating."""

    PRIMARY_HEALTHY = "primary_healthy"
    BACKUP_FAILOVER = "backup_failover"
    DEGRADED = "degraded"
    UNKNOWN = "unknown"


class UnifiAdapter:
    """Reads UniFi site health and Dual-WAN status (strictly read-only)."""

    def __init__(
        self,
        target: UnifiTargetConfig,
        client: httpx.Client | None = None,
    ) -> None:
        self.target = target
        self._client = client

    def _headers(self) -> dict[str, str]:
        api_key = os.environ.get(self.target.api_key_env, "")
        return {"X-API-KEY": api_key} if api_key else {}

    def _get_client(self) -> tuple[httpx.Client, bool]:
        if self._client is not None:
            return self._client, False
        return (
            httpx.Client(
                base_url=self.target.url.rstrip("/"),
                verify=self.target.verify_tls,
                headers=self._headers(),
                timeout=8.0,
            ),
            True,
        )

    def poll(self) -> TargetHealth:
        """Poll UniFi Dual-WAN health, latency, packet loss, and device alarms."""
        client, owns_client = self._get_client()
        try:
            resp = client.get(f"/proxy/network/api/s/{self.target.site}/stat/health")
            resp.raise_for_status()
            subsystems: list[dict[str, Any]] = resp.json().get("data", [])

            wan_entry = next(
                (item for item in subsystems if item.get("subsystem") == "wan"), {}
            )
            active_wan = str(wan_entry.get("active_wan", self.target.wan1_name))
            wan1_up = bool(wan_entry.get("wan1_up", True))
            wan2_up = bool(wan_entry.get("wan2_up", True))
            latency_ms = float(wan_entry.get("latency_ms", 0.0))
            packet_loss = float(wan_entry.get("packet_loss_pct", 0.0))
            isp_name = str(wan_entry.get("isp_name", "primary-isp"))

            logs: list[str] = [str(line) for line in wan_entry.get("recent_logs", [])]

            if not wan1_up and wan2_up:
                wan_state = WanState.BACKUP_FAILOVER
                status = HealthStatus.DEGRADED
                summary = (
                    f"FAILOVER active on {self.target.wan2_name} ({isp_name}) "
                    f"latency={latency_ms:.1f}ms loss={packet_loss:.1f}% — updates deferred"
                )
            elif not wan1_up and not wan2_up:
                wan_state = WanState.DEGRADED
                status = HealthStatus.CRITICAL
                summary = "BOTH WAN uplinks down"
            elif (
                latency_ms > self.target.max_latency_ms
                or packet_loss > self.target.max_packet_loss_pct
            ):
                wan_state = WanState.DEGRADED
                status = HealthStatus.DEGRADED
                summary = (
                    f"{active_wan} degraded: latency={latency_ms:.1f}ms "
                    f"loss={packet_loss:.1f}%"
                )
            else:
                wan_state = WanState.PRIMARY_HEALTHY
                status = HealthStatus.HEALTHY
                summary = (
                    f"{active_wan} healthy ({isp_name}) "
                    f"latency={latency_ms:.1f}ms loss={packet_loss:.1f}%"
                )

            return TargetHealth(
                target_id=self.target.name,
                source="unifi",
                status=status,
                summary=summary,
                metrics={
                    "wan_state": wan_state.value,
                    "active_wan": active_wan,
                    "wan1_up": wan1_up,
                    "wan2_up": wan2_up,
                    "latency_ms": round(latency_ms, 1),
                    "packet_loss_pct": round(packet_loss, 2),
                },
                logs=logs,
                details={"wan": wan_entry},
            )
        except Exception as exc:
            return TargetHealth(
                target_id=self.target.name,
                source="unifi",
                status=HealthStatus.UNKNOWN,
                summary=f"unreachable: {exc}",
                metrics={"wan_state": WanState.UNKNOWN.value},
            )
        finally:
            if owns_client:
                client.close()

    def current_wan_state(self) -> WanState:
        """Convenience helper returning normalized Dual-WAN state."""
        health = self.poll()
        raw = str(health.metrics.get("wan_state", WanState.UNKNOWN.value))
        try:
            return WanState(raw)
        except ValueError:
            return WanState.UNKNOWN
