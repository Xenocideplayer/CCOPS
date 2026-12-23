"""Read-only UniFi Controller Dual-WAN telemetry adapter (fail-closed on missing WAN data)."""

from __future__ import annotations

import os
from enum import Enum
from typing import Any

import httpx

from clawops.adapters.base import HealthStatus, TargetHealth, bounded_get_json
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
                trust_env=False,
            ),
            True,
        )

    def poll(self) -> TargetHealth:
        """Poll UniFi Dual-WAN health; missing WAN data or traffic on WAN2 is never PRIMARY_HEALTHY."""
        client, owns_client = self._get_client()
        try:
            status_code, body = bounded_get_json(client, f"/proxy/network/api/s/{self.target.site}/stat/health")
            if status_code >= 400:
                raise httpx.HTTPStatusError(f"HTTP {status_code}", request=httpx.Request("GET", self.target.url), response=httpx.Response(status_code))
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

            uptime_stats = wan_entry.get("uptime_stats") if isinstance(wan_entry.get("uptime_stats"), dict) else {}
            wan2_key_upper = self.target.wan2_name.upper()
            wan2_stats = next(
                (
                    v
                    for k, v in uptime_stats.items()
                    if isinstance(k, str) and k.upper() in (wan2_key_upper, "WAN2") and isinstance(v, dict)
                ),
                None,
            )

            wan1_up = bool(wan1_up_raw) if wan1_up_raw is not None else (unifi_status == "ok")
            # True or False on evidence about the link right now, "unknown" when there is none. Only `is True` counts as up.
            wan2_up: bool | str
            if wan2_up_raw is not None:
                wan2_up = bool(wan2_up_raw)
            elif wan2_entry is not None:
                wan2_up = str(wan2_entry.get("status", "")).lower() == "ok"
            elif wan2_stats is not None:
                # `availability` covers a whole period, so a link that died an hour ago still has some. Running uptime
                # with no downtime is the only current evidence here.
                try:
                    uptime_s = float(wan2_stats.get("uptime") or 0.0)
                    downtime_s = float(wan2_stats.get("downtime") or 0.0)
                except (TypeError, ValueError):
                    uptime_s, downtime_s = 0.0, 0.0
                wan2_up = True if uptime_s > 0.0 and downtime_s == 0.0 else "unknown"
            else:
                wan2_up = False

            dual_wan_present = bool(wan2_entry is not None or wan2_up_raw is not None or wan2_stats is not None)
            if active_wan_raw is not None:
                active_wan = str(active_wan_raw)
            elif not wan1_up and wan2_up is True:
                active_wan = self.target.wan2_name
            else:
                active_wan = self.target.wan1_name

            raw_latency = wan_entry.get("latency_ms")
            if raw_latency is None and uptime_stats:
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
            # Keep device-chosen strings (isp_name, raw active_wan) in logs so they are scrubbed
            # and fenced inside <UNTRUSTED_TELEMETRY>, never embedded raw in trusted summaries.
            logs.append(f"unifi wan telemetry: active_wan={active_wan[:64]} isp={isp_name[:80]}")

            # Audit #6 D6b: traffic on WAN2 (even if wan1_up is True) is BACKUP_FAILOVER, not PRIMARY_HEALTHY
            on_backup_wan = active_wan.upper() != self.target.wan1_name.upper()

            # The egress lockdown must not wait for proof that the backup link works: a primary that is down with a
            # backup that is not known to be down, or a gateway that names the backup as active, is enough.
            backup_may_carry_traffic = on_backup_wan or (not wan1_up and wan2_up is not False)

            if not wan1_up and wan2_up is not True:
                wan_state = WanState.DEGRADED
                status = HealthStatus.CRITICAL
                summary = ("primary WAN down, backup WAN not confirmed up" if wan2_up == "unknown"
                           else "BOTH WAN uplinks down")
            elif not wan1_up or on_backup_wan:
                wan_state = WanState.BACKUP_FAILOVER
                status = HealthStatus.DEGRADED
                summary = (
                    f"FAILOVER active on backup WAN "
                    f"latency={latency_ms:.1f}ms loss={packet_loss:.1f}% — updates deferred"
                )
            elif (
                latency_ms > self.target.max_latency_ms
                or packet_loss > self.target.max_packet_loss_pct
            ):
                wan_state = WanState.DEGRADED
                status = HealthStatus.DEGRADED
                summary = f"primary WAN degraded: latency={latency_ms:.1f}ms loss={packet_loss:.1f}%"
            else:
                wan_state = WanState.PRIMARY_HEALTHY
                status = HealthStatus.HEALTHY
                summary = f"primary WAN healthy: latency={latency_ms:.1f}ms loss={packet_loss:.1f}%"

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
                    "backup_may_carry_traffic": backup_may_carry_traffic,
                    "dual_wan": dual_wan_present,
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
                summary="unifi unreachable",
                logs=[f"unifi poll error: {type(exc).__name__}: {str(exc)[:200]}"],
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
