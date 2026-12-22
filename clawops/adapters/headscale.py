"""Strictly read-only Headscale control-plane adapter (fail-closed on missing 'nodes' list)."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

import httpx

from clawops.adapters.base import HealthStatus, TargetHealth, bounded_get_json
from clawops.config import HeadscaleTargetConfig


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = raw.strip()
    if not text or text.startswith("0001-01-01"):
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class HeadscaleAdapter:
    """Reads Headscale GET /api/v1/node only (zero DELETE or key-creation methods)."""

    def __init__(
        self,
        target: HeadscaleTargetConfig,
        client: httpx.Client | None = None,
    ) -> None:
        self.target = target
        self._client = client

    def _headers(self) -> dict[str, str]:
        api_key = os.environ.get(self.target.api_key_env, "")
        return {"Authorization": f"Bearer {api_key}"} if api_key else {}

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

    def poll(self, now: datetime | None = None) -> TargetHealth:
        """Poll Headscale node health, offline peers, and expired/expiring keys."""
        current_time = now or datetime.now(timezone.utc)
        client, owns_client = self._get_client()
        try:
            status_code, body = bounded_get_json(client, "/api/v1/node")
            if status_code >= 400:
                raise httpx.HTTPStatusError(f"HTTP {status_code}", request=httpx.Request("GET", self.target.url), response=httpx.Response(status_code))
            # Audit #6 D7: missing or non-list 'nodes' field must fail closed as UNKNOWN
            if not isinstance(body, dict) or not isinstance(body.get("nodes"), list):
                return TargetHealth(
                    target_id=self.target.name,
                    source="headscale",
                    status=HealthStatus.UNKNOWN,
                    summary="headscale response missing 'nodes' list",
                )
            nodes: list[dict[str, Any]] = body["nodes"]

            offline_nodes: list[str] = []
            expired_keys: list[str] = []
            expiring_soon: list[str] = []

            for node in nodes:
                if not isinstance(node, dict):
                    continue
                name = str(node.get("givenName") or node.get("name") or "unknown")
                if not bool(node.get("online", False)):
                    offline_nodes.append(name)
                exp_dt = _parse_iso_utc(node.get("expiry"))
                if exp_dt is not None:
                    delta_days = (exp_dt - current_time).total_seconds() / 86400.0
                    if delta_days <= 0:
                        expired_keys.append(name)
                    elif delta_days <= self.target.key_expiry_warn_days:
                        expiring_soon.append(f"{name}({delta_days:.1f}d)")

            status = HealthStatus.HEALTHY
            reasons: list[str] = []
            if expired_keys:
                status = HealthStatus.CRITICAL
                reasons.append(f"expired node keys: {', '.join(expired_keys)}")
            if offline_nodes:
                if status == HealthStatus.HEALTHY:
                    status = HealthStatus.DEGRADED
                reasons.append(f"offline nodes: {', '.join(offline_nodes)}")
            if expiring_soon:
                if status == HealthStatus.HEALTHY:
                    status = HealthStatus.DEGRADED
                reasons.append(f"keys expiring soon: {', '.join(expiring_soon)}")

            summary = (
                "; ".join(reasons)
                if reasons
                else f"headscale mesh healthy ({len(nodes)}/{len(nodes)} nodes online)"
            )
            return TargetHealth(
                target_id=self.target.name,
                source="headscale",
                status=status,
                summary=summary,
                metrics={
                    "total_nodes": len(nodes),
                    "online_nodes": len(nodes) - len(offline_nodes),
                    "offline_count": len(offline_nodes),
                    "expired_key_count": len(expired_keys),
                },
                details={
                    "offline_nodes": offline_nodes,
                    "expired_keys": expired_keys,
                    "expiring_soon": expiring_soon,
                },
            )
        except Exception as exc:
            return TargetHealth(
                target_id=self.target.name,
                source="headscale",
                status=HealthStatus.UNKNOWN,
                summary="headscale unreachable",
                logs=[f"headscale poll error: {type(exc).__name__}: {str(exc)[:200]}"],
            )
        finally:
            if owns_client:
                client.close()
