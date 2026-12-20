"""Collector side: reads a remote machine's /v1/health. Works for clawops-probe and for Chino's clawops-node."""

from __future__ import annotations

import math
import os

import httpx

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.config import RemoteNodeConfig
from clawops.osinfo import FACT_KINDS, plain

MAX_BODY = 131072
METRIC_KEYS = ("cpu_pct", "mem_pct", "disk_root_pct", "max_temp_c", "temp_c", "uptime_s", "load_1m",
               "battery_charge_pct", "failed_unit_count")
STATUS = {"ok": HealthStatus.HEALTHY, "healthy": HealthStatus.HEALTHY,
          "degraded": HealthStatus.DEGRADED, "critical": HealthStatus.CRITICAL}


def _num(v: object) -> bool:
    return type(v) in (int, float) and math.isfinite(v) and -1e15 < v < 1e18


class RemoteNodeAdapter:
    """GET /v1/health only. The reply is untrusted: sizes, types and text are re-checked before use."""

    def __init__(self, node: RemoteNodeConfig, client: httpx.Client | None = None) -> None:
        self.node, self._client = node, client

    def poll(self) -> TargetHealth:
        token = os.environ.get(self.node.token_env, "")
        name = self.node.name
        if not token:
            return TargetHealth(target_id=name, source="remote_node", status=HealthStatus.UNKNOWN,
                                summary=f"no token: set {self.node.token_env}")
        client = self._client or httpx.Client(verify=self.node.verify_tls, timeout=6.0, follow_redirects=False)
        try:
            resp = client.get(self.node.url.rstrip("/") + "/v1/health", headers={"Authorization": f"Bearer {token}"})
        except httpx.HTTPError:
            return TargetHealth(target_id=name, source="remote_node", status=HealthStatus.CRITICAL,
                                summary="unreachable", metrics={"reachable": False})
        finally:
            if self._client is None:
                client.close()
        if resp.status_code in (401, 403):
            return TargetHealth(target_id=name, source="remote_node", status=HealthStatus.UNKNOWN, summary="token rejected")
        if resp.status_code != 200 or len(resp.content) > MAX_BODY:
            return TargetHealth(target_id=name, source="remote_node", status=HealthStatus.UNKNOWN,
                                summary=f"unexpected reply ({resp.status_code})")
        try:
            doc = resp.json()
        except ValueError:
            doc = None
        if not isinstance(doc, dict):
            return TargetHealth(target_id=name, source="remote_node", status=HealthStatus.UNKNOWN, summary="unreadable reply")
        status = STATUS.get(str(doc.get("status")), HealthStatus.UNKNOWN)
        metrics: dict = {"reachable": True}
        raw = doc.get("metrics") if isinstance(doc.get("metrics"), dict) else {}
        raw = {**raw, "disk_root_pct": raw.get("disk_root_pct", doc.get("disk_root_pct"))}
        for key in METRIC_KEYS:
            if _num(raw.get(key)) and raw[key] >= 0:
                metrics[key] = raw[key]
        facts = []
        for f in (doc.get("facts") if isinstance(doc.get("facts"), list) else [])[:24]:
            if isinstance(f, dict) and f.get("kind") in FACT_KINDS and isinstance(f.get("key"), str):
                facts.append({"key": plain(f["key"], 40), "label": plain(f.get("label", ""), 40), "kind": f["kind"], "value": f.get("value")})
        problems = [plain(p, 80) for p in (doc.get("problems") if isinstance(doc.get("problems"), list) else [])[:8] if isinstance(p, str)]
        if status == HealthStatus.HEALTHY:
            summary = plain(next((f["value"] for f in facts if f["key"] == "os" and isinstance(f["value"], str)), "reachable"), 60)
        else:
            summary = "; ".join(problems) or str(doc.get("status"))[:40]
        return TargetHealth(target_id=name, source="remote_node", status=status, summary=summary, metrics=metrics,
                            details={"facts": facts})
