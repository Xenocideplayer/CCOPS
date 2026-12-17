"""Read-only UniFi Controller Dual-WAN telemetry adapter (fail-closed on missing WAN data)."""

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
    """Reads UniFi site health and Dual-WAN status (strictly read-only, fail-closed)."""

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
        """Poll UniFi Dual-WAN health; missing WAN data or traffic on WAN2 is never PRIMARY_HEALTHY."""
        client, owns_client = self._get_client()
        try:
            resp = client.get(f"/proxy/network/api/s/{self.target.site}/stat/health")
            resp.raise_for_status()
            body = resp.json()
            subsystems = body.get("data") if isinstance(body, dict) else None
            if not isinstance(subsystems, list):
                return TargetHealth(
                    target_id=self.target.name,
                    source="unifi",
                    status=HealthStatus.UNKNOWN,
                    summary="unifi stat/health returned invalid data",
                    metrics={"wan_state": WanState.UNKNOWN.value},
                )

            wan_entry = next(
                (item for item in subsystems if isinstance(item, dict) and item.get("subsystem") == "wan"),
                None,
            )
            wan2_entry = next(
                (item for item in subsystems if isinstance(item, dict) and item.get("subsystem") == "wan2"),
                None,
            )
            # Audit #6 D6: missing WAN subsystem must fail closed as UNKNOWN
            if wan_entry is None:
                return TargetHealth(
                    target_id=self.target.name,
                    source="unifi",
                    status=HealthStatus.UNKNOWN,
                    summary="unifi response missing 'wan' subsystem — updates deferred",
                    metrics={"wan_state": WanState.UNKNOWN.value},
                )

            active_wan_raw = wan_entry.get("active_wan")
            wan1_up_raw = wan_entry.get("wan1_up")
            wan2_up_raw = wan_entry.get("wan2_up")
            unifi_status = str(wan_entry.get("status", "")).lower()

            # Support both explicit Dual-WAN fields and real UniFi OS `stat/health` fields
            if wan1_up_raw is None and active_wan_raw is None and not unifi_status:
                return TargetHealth(
                    target_id=self.target.name,
                    source="unifi",
                    status=HealthStatus.UNKNOWN,
                    summary="unifi wan subsystem missing link status fields",
                    metrics={"wan_state": WanState.UNKNOWN.value},
                )

            wan1_up = bool(wan1_up_raw) if wan1_up_raw is not None else (unifi_status == "ok")
            if wan2_up_raw is not None:
                wan2_up = bool(wan2_up_raw)
            elif wan2_entry is not None:
                wan2_up = str(wan2_entry.get("status", "")).lower() == "ok"
            else:
                wan2_up = False

            if active_wan_raw is not None:
                active_wan = str(active_wan_raw)
            elif not wan1_up and wan2_up:
                active_wan = self.target.wan2_name
            else:
                active_wan = self.target.wan1_name

            raw_latency = wan_entry.get("latency_ms")
            if raw_latency is None:
                uptime_stats = wan_entry.get("uptime_stats")
                if isinstance(uptime_stats, dict):
                    wan_stats = uptime_stats.get("WAN") or uptime_stats.get("wan") or {}
                    if isinstance(wan_stats, dict):
                        raw_latency = wan_stats.get("latency_average")
            try:
                latency_ms = float(raw_latency or 0.0)
            except (TypeError, ValueError):
                latency_ms = 0.0
            try:
                packet_loss = float(wan_entry.get("packet_loss_pct", 0.0) or 0.0)
            except (TypeError, ValueError):
                packet_loss = 0.0
            isp_name = str(wan_entry.get("isp_name") or wan_entry.get("isp_organization") or "primary-isp")
            logs: list[str] = [str(line) for line in wan_entry.get("recent_logs", [])]

            # Audit #6 D6b: traffic on WAN2 (even if wan1_up is True) is BACKUP_FAILOVER, not PRIMARY_HEALTHY
            on_backup_wan = active_wan.upper() != self.target.wan1_name.upper()

            if not wan1_up and not wan2_up:
                wan_state = WanState.DEGRADED
                status = HealthStatus.CRITICAL
                summary = "BOTH WAN uplinks down"
            elif (not wan1_up and wan2_up) or on_backup_wan:
                wan_state = WanState.BACKUP_FAILOVER
                status = HealthStatus.DEGRADED
                summary = (
                    f"FAILOVER active on {active_wan} ({isp_name}) "
                    f"latency={latency_ms:.1f}ms loss={packet_loss:.1f}% — updates deferred"
                )
            elif (
                latency_ms > self.target.max_latency_ms
                or packet_loss > self.target.max_packet_loss_pct
            ):
                wan_state = WanState.DEGRADED
                status = HealthStatus.DEGRADED
                summary = f"{active_wan} degraded: latency={latency_ms:.1f}ms loss={packet_loss:.1f}%"
            else:
                wan_state = WanState.PRIMARY_HEALTHY
                status = HealthStatus.HEALTHY
                summary = f"{active_wan} healthy ({isp_name}) latency={latency_ms:.1f}ms loss={packet_loss:.1f}%"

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
