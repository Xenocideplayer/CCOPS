"""Proxmox VE adapter: read-only node/ZFS/update telemetry + strictly allowlisted canary ops."""

from __future__ import annotations

import os
import re
from typing import Any

import httpx

from clawops.adapters.base import HealthStatus, MutationRefusedError, TargetHealth, bounded_get_json
from clawops.config import ClawOpsConfig, ProxmoxTargetConfig

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_SAFE_VM_HOSTNAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")


def _validate_canary_token(value: str, label: str) -> str:
    clean = value.strip()
    if not _SAFE_TOKEN_RE.match(clean) or ".." in clean:
        raise ValueError(f"Invalid canary {label}: {value!r}")
    return clean


class ProxmoxAdapter:
    """Queries Proxmox VE REST API and manages strictly allowlisted canary services."""

    def __init__(
        self,
        target: ProxmoxTargetConfig,
        root_config: ClawOpsConfig,
        client: httpx.Client | None = None,
    ) -> None:
        self.target = target
        self.root_config = root_config
        self._client = client

    def _headers(self) -> dict[str, str]:
        token_id = os.environ.get(self.target.token_id_env, "")
        token_secret = os.environ.get(self.target.token_secret_env, "")
        if token_id and token_secret:
            return {"Authorization": f"PVEAPIToken={token_id}={token_secret}"}
        return {}

    def _get_client(self) -> tuple[httpx.Client, bool]:
        if self._client is not None:
            return self._client, False
        return (
            httpx.Client(
                base_url=self.target.url.rstrip("/"),
                verify=self.target.verify_tls,
                timeout=8.0,
                headers=self._headers(),
                trust_env=False,
            ),
            True,
        )

    def _get_canary_client(self) -> tuple[httpx.Client, bool]:
        """Dedicated canary client with NO Proxmox PVEAPIToken header and trust_env=False."""
        if self._client is not None:
            return self._client, False
        return (
            httpx.Client(
                verify=self.target.verify_tls,
                timeout=8.0,
                trust_env=False,
            ),
            True,
        )

    def poll(self) -> TargetHealth:
        """Collect read-only Proxmox node, ZFS, apt update, and canary health."""
        client, owns_client = self._get_client()
        try:
            node = self.target.node
            status_code, status_body = bounded_get_json(client, f"/api2/json/nodes/{node}/status")
            if status_code >= 400 or not isinstance(status_body, dict):
                raise httpx.HTTPStatusError(f"HTTP {status_code}", request=httpx.Request("GET", self.target.url), response=httpx.Response(status_code))
            node_data: dict[str, Any] = status_body.get("data", {})

            cpu_pct = round(float(node_data.get("cpu", 0.0)) * 100.0, 1)
            mem = node_data.get("memory", {})
            mem_used = float(mem.get("used", 0))
            mem_total = float(mem.get("total", 1)) or 1.0
            mem_pct = round((mem_used / mem_total) * 100.0, 1)
            uptime_s = int(node_data.get("uptime", 0))

            rootfs = node_data.get("rootfs", {}) if isinstance(node_data.get("rootfs"), dict) else {}
            rootfs_used = float(rootfs.get("used", 0) or 0)
            rootfs_total = float(rootfs.get("total", 0) or 0)
            disk_root_pct = round((rootfs_used / rootfs_total) * 100.0, 1) if rootfs_total > 0 else None

            zfs_degraded: list[str] = []
            zfs_pools_summary: list[str] = []
            subcheck_errors: list[str] = []

            # Audit #6 D11: non-200 on enabled ZFS/apt sub-checks must not silently report HEALTHY
            if self.target.check_zfs:
                zfs_resp = client.get(f"/api2/json/nodes/{node}/disks/zfs")
                if zfs_resp.status_code == 200:
                    for pool in zfs_resp.json().get("data", []):
                        pname = str(pool.get("name", "zfs"))[:32]
                        health = str(pool.get("health", "ONLINE")).upper()
                        zfs_pools_summary.append(f"{pname}:{health}")
                        if health != "ONLINE":
                            zfs_degraded.append(f"{pname}:{health}")
                else:
                    subcheck_errors.append(f"zfs HTTP {zfs_resp.status_code}")

            # Opportunistic read-only VM, LXC, and storage inventory (never degrades on 403/404)
            facts: list[dict[str, Any]] = []
            if uptime_s > 0:
                facts.append({"key": "uptime", "label": "Uptime", "kind": "duration", "value": uptime_s})
            if mem_total > 1:
                facts.append({"key": "mem_total", "label": "Total memory", "kind": "bytes", "value": int(mem_total)})
            if rootfs_total > 0:
                facts.append({"key": "rootfs_total", "label": "Root filesystem", "kind": "bytes", "value": int(rootfs_total)})
            if zfs_pools_summary:
                facts.append({"key": "zfs_pools", "label": "ZFS pools", "kind": "text", "value": ", ".join(zfs_pools_summary[:6])[:80]})

            def _guest_fact(endpoint: str, key: str, label: str) -> None:
                try:
                    sc_g, body_g = bounded_get_json(client, f"/api2/json/nodes/{node}/{endpoint}")
                    if sc_g != 200 or not isinstance(body_g, dict):
                        return
                    items = [x for x in body_g.get("data", []) if isinstance(x, dict)]
                    if not items:
                        # Proxmox lists only what the token may audit, so an empty list does not prove there are none.
                        facts.append({"key": key, "label": label, "kind": "text", "value": "none visible to this token"})
                        return
                    running = [x for x in items if str(x.get("status", "")).lower() == "running"]
                    stopped = len(items) - len(running)
                    names = [str(x.get("name") or x.get("vmid", ""))[:20] for x in running[:4]]
                    suffix = f" ({', '.join(names)}{'…' if len(running) > 4 else ''})" if names else ""
                    val = f"{len(running)} running" + (f" / {stopped} stopped" if stopped else "") + suffix
                    facts.append({"key": key, "label": label, "kind": "text", "value": val[:80]})
                except Exception:
                    pass

            _guest_fact("qemu", "vms", "VMs")
            _guest_fact("lxc", "lxcs", "LXC containers")

            try:
                sc_st, body_st = bounded_get_json(client, f"/api2/json/nodes/{node}/storage")
                if sc_st == 200 and isinstance(body_st, dict):
                    stores: list[str] = []
                    for item in body_st.get("data", [])[:8]:
                        if not isinstance(item, dict) or not item.get("storage"):
                            continue
                        sname = str(item["storage"])[:20]
                        stotal = float(item.get("total", 0) or 0)
                        sused = float(item.get("used", 0) or 0)
                        if stotal > 0:
                            stores.append(f"{sname} ({round((sused / stotal) * 100)}%)")
                        else:
                            stores.append(sname)
                    if stores:
                        facts.append({"key": "storage", "label": "Datastores", "kind": "text", "value": ", ".join(stores)[:80]})
            except Exception:
                pass

            pending_updates = 0
            if self.target.check_updates:
                upd_resp = client.get(f"/api2/json/nodes/{node}/apt/update")
                if upd_resp.status_code == 200:
                    pending_updates = len(upd_resp.json().get("data", []))
                else:
                    subcheck_errors.append(f"apt/update HTTP {upd_resp.status_code}")

            logs: list[str] = []
            logs_resp = client.get(f"/api2/json/nodes/{node}/syslog", params={"limit": 50})
            if logs_resp.status_code == 200:
                for entry in logs_resp.json().get("data", []):
                    line = entry.get("t") if isinstance(entry, dict) else str(entry)
                    if line:
                        logs.append(str(line))

            canary_info: dict[str, Any] = {}
            canary_unhealthy = False
            if self.target.canary_service_url:
                canary_ok, canary_info = self.get_canary_health()
                canary_unhealthy = not canary_ok
                for line in (canary_info.get("recent_logs", []) if isinstance(canary_info, dict) else []):
                    logs.append(str(line))

            status = HealthStatus.HEALTHY
            reasons: list[str] = []
            if zfs_degraded:
                status = HealthStatus.CRITICAL
                reasons.append(f"ZFS degraded ({', '.join(zfs_degraded)})")
            if canary_unhealthy:
                status = HealthStatus.CRITICAL
                reasons.append(
                    f"canary {canary_info.get('version', '?')} unhealthy (HTTP {canary_info.get('http_code', 503)})"
                )
            if subcheck_errors:
                if status == HealthStatus.HEALTHY:
                    status = HealthStatus.DEGRADED
                reasons.append(f"sub-check failed: {', '.join(subcheck_errors)}")
            if cpu_pct >= 90.0 or mem_pct >= 92.0:
                if status == HealthStatus.HEALTHY:
                    status = HealthStatus.DEGRADED
                reasons.append(f"high load cpu={cpu_pct}% mem={mem_pct}%")

            summary = (
                "; ".join(reasons)
                if reasons
                else f"node={node} cpu={cpu_pct}% mem={mem_pct}% updates={pending_updates}"
            )
            metrics_out: dict[str, Any] = {
                "cpu_pct": cpu_pct,
                "mem_pct": mem_pct,
                "uptime_s": uptime_s,
                "zfs_degraded_count": len(zfs_degraded),
                "canary_version": str(canary_info.get("version", "n/a")),
                "canary_ok": not canary_unhealthy,
            }
            if disk_root_pct is not None:
                metrics_out["disk_root_pct"] = disk_root_pct
            return TargetHealth(
                target_id=self.target.name,
                source="proxmox",
                status=status,
                summary=summary,
                metrics=metrics_out,
                logs=logs,
                pending_updates=pending_updates,
                details={
                    "node": node,
                    "zfs_degraded": zfs_degraded,
                    "subcheck_errors": subcheck_errors,
                    "canary": canary_info,
                    "facts": facts,
                },
            )
        except Exception as exc:
            return TargetHealth(
                target_id=self.target.name,
                source="proxmox",
                status=HealthStatus.UNKNOWN,
                summary="proxmox unreachable",
                logs=[f"proxmox poll error: {type(exc).__name__}: {str(exc)[:200]}"],
            )
        finally:
            if owns_client:
                client.close()

    def _require_allowlisted(self, mutable_target_id: str) -> None:
        if not self.root_config.is_mutable_allowed(mutable_target_id):
            raise MutationRefusedError(
                f"Target '{mutable_target_id}' is not in gating.allowlisted_mutable_targets "
                f"({self.root_config.gating.allowlisted_mutable_targets}); mutation refused."
            )

    def get_canary_health(self) -> tuple[bool, dict[str, Any]]:
        """Check canary /health endpoint; fail closed on missing healthy=True, bad body, or errors (D12)."""
        if not self.target.canary_service_url:
            return False, {"error": "no canary_service_url configured"}
        client, owns_client = self._get_canary_client()
        try:
            resp = client.get(f"{self.target.canary_service_url.rstrip('/')}/health")
            try:
                body = resp.json()
            except ValueError:
                return False, {"error": "non-json canary response", "http_code": resp.status_code}
            if not isinstance(body, dict):
                return False, {"error": "non-object canary response", "http_code": resp.status_code}
            is_healthy = resp.status_code == 200 and body.get("healthy") is True
            return is_healthy, body
        except Exception as exc:
            return False, {"error": f"canary unreachable: {type(exc).__name__}"}
        finally:
            if owns_client:
                client.close()

    def snapshot_canary(self, mutable_target_id: str = "canary-app") -> dict[str, Any]:
        """Create a pre-update snapshot of an explicitly allowlisted canary service."""
        self._require_allowlisted(mutable_target_id)
        if not self.target.canary_service_url:
            raise ValueError("canary_service_url is not configured")
        client, owns_client = self._get_canary_client()
        try:
            resp = client.post(
                f"{self.target.canary_service_url.rstrip('/')}/snapshot",
                json={"target": mutable_target_id},
            )
            resp.raise_for_status()
            return resp.json()
        finally:
            if owns_client:
                client.close()

    def deploy_canary(self, version: str, mutable_target_id: str = "canary-app") -> dict[str, Any]:
        """Deploy a target version to an explicitly allowlisted canary service."""
        self._require_allowlisted(mutable_target_id)
        clean_version = _validate_canary_token(version, "version")
        if not self.target.canary_service_url:
            raise ValueError("canary_service_url is not configured")
        client, owns_client = self._get_canary_client()
        try:
            resp = client.post(
                f"{self.target.canary_service_url.rstrip('/')}/deploy",
                json={"target": mutable_target_id, "version": clean_version},
            )
            resp.raise_for_status()
            return resp.json()
        finally:
            if owns_client:
                client.close()

    def rollback_canary(
        self, snapshot_id: str | None = None, mutable_target_id: str = "canary-app"
    ) -> dict[str, Any]:
        """Roll back an explicitly allowlisted canary service to its previous snapshot."""
        self._require_allowlisted(mutable_target_id)
        clean_snap = (
            _validate_canary_token(snapshot_id, "snapshot_id")
            if snapshot_id is not None
            else None
        )
        if not self.target.canary_service_url:
            raise ValueError("canary_service_url is not configured")
        client, owns_client = self._get_canary_client()
        try:
            resp = client.post(
                f"{self.target.canary_service_url.rstrip('/')}/rollback",
                json={"target": mutable_target_id, "snapshot_id": clean_snap},
            )
            resp.raise_for_status()
            return resp.json()
        finally:
            if owns_client:
                client.close()

    def clone_os_template(
        self,
        template_name: str,
        new_vmid: int,
        hostname: str,
        *,
        full: bool = True,
        wan_primary_healthy: bool = True,
        ups_on_battery: bool = False,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Clone an explicitly allowlisted Proxmox OS template (9000-9999) into a bounded staging VMID.

        Refuses unapproved template names, out-of-range VMIDs (protecting prod VMIDs), invalid
        hostnames, and any provisioning during backup WAN2 failover or UPS on-battery state.
        Defaults to dry_run=True so chat previews never mutate infrastructure without explicit approval.
        """
        key = template_name.strip().lower()
        if key not in self.target.allowed_os_templates:
            raise MutationRefusedError(
                f"OS template '{key}' is not in allowed_os_templates "
                f"({sorted(self.target.allowed_os_templates)}); provisioning refused."
            )
        if not wan_primary_healthy or ups_on_battery:
            state = "UPS on battery" if ups_on_battery else "backup WAN failover active"
            raise MutationRefusedError(f"VM template provisioning deferred: {state}.")

        vmid = int(new_vmid)
        if not (self.target.clone_vmid_min <= vmid <= self.target.clone_vmid_max):
            raise ValueError(
                f"new_vmid {vmid} outside allowed provisioning range "
                f"[{self.target.clone_vmid_min}, {self.target.clone_vmid_max}]"
            )
        clean_host = hostname.strip().lower()
        if not _SAFE_VM_HOSTNAME_RE.match(clean_host):
            raise ValueError(f"Invalid VM hostname: {hostname!r}")

        template_id = self.target.allowed_os_templates[key]
        endpoint = f"/api2/json/nodes/{self.target.node}/qemu/{template_id}/clone"
        payload = {"newid": vmid, "name": clean_host, "full": 1 if full else 0}
        if dry_run:
            return {
                "dry_run": True,
                "node": self.target.node,
                "template": key,
                "template_id": template_id,
                "new_vmid": vmid,
                "hostname": clean_host,
                "endpoint": endpoint,
                "provisioned": False,
            }

        client, owns_client = self._get_client()
        try:
            resp = client.post(endpoint, json=payload)
            resp.raise_for_status()
            body = resp.json() if resp.content else {}
            return {
                "dry_run": False,
                "node": self.target.node,
                "template": key,
                "template_id": template_id,
                "new_vmid": vmid,
                "hostname": clean_host,
                "provisioned": True,
                "response": body,
            }
        finally:
            if owns_client:
                client.close()
