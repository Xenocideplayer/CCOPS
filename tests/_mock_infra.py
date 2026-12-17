"""In-process FastAPI test fixtures for Proxmox, multi-vendor Redfish BMC, and UniFi Dual-WAN.

Lives strictly inside tests/ so @Xenocideplayer's /sim/ directory remains untouched.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse


@dataclass
class MockInfraState:
    wan1_up: bool = True
    wan2_up: bool = True
    active_wan: str = "WAN1"
    r730_temp_c: float = 42.0
    zfs_health: str = "ONLINE"
    canary_version: str = "v1"
    canary_snapshots: list[dict[str, Any]] = field(default_factory=list)


def make_proxmox_app(state: MockInfraState) -> FastAPI:
    app = FastAPI()

    @app.get("/api2/json/nodes/{node}/status")
    def node_status(node: str) -> dict[str, Any]:
        return {"data": {"node": node, "cpu": 0.14, "memory": {"used": 20, "total": 100}, "uptime": 9999}}

    @app.get("/api2/json/nodes/{node}/disks/zfs")
    def node_zfs(node: str) -> dict[str, Any]:
        return {"data": [{"name": "rpool", "health": state.zfs_health}]}

    @app.get("/api2/json/nodes/{node}/apt/update")
    def node_upd(node: str) -> dict[str, Any]:
        return {"data": [{"Package": "canary-app", "Version": "2.0"}]}

    @app.get("/api2/json/nodes/{node}/syslog")
    def node_syslog(node: str) -> dict[str, Any]:
        return {"data": []}

    @app.get("/canary/health")
    def canary_health() -> Response:
        if state.canary_version == "v2":
            return JSONResponse(
                status_code=503,
                content={"version": "v2", "healthy": False, "error": "crash loop in v2"},
            )
        return JSONResponse(status_code=200, content={"version": state.canary_version, "healthy": True})

    @app.post("/canary/snapshot")
    def canary_snapshot(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        snap = {"snapshot_id": f"snap-{len(state.canary_snapshots) + 1}", "version": state.canary_version}
        state.canary_snapshots.append(snap)
        return snap

    @app.post("/canary/deploy")
    def canary_deploy(payload: dict[str, Any]) -> dict[str, Any]:
        prev = state.canary_version
        state.canary_version = str(payload["version"])
        return {"previous": prev, "deployed": state.canary_version}

    @app.post("/canary/rollback")
    def canary_rollback(payload: dict[str, Any] | None = None) -> dict[str, Any]:
        target = state.canary_snapshots[-1]["version"] if state.canary_snapshots else "v1"
        state.canary_version = target
        return {"restored_version": target}

    return app


def make_redfish_app(state: MockInfraState, *, chassis_id: str = "1", system_id: str = "1") -> FastAPI:
    """Multi-vendor Redfish mock (supports HPE/Supermicro/OpenBMC member discovery, not just Dell)."""
    app = FastAPI()

    @app.get("/redfish/v1/Chassis")
    def chassis_col() -> dict[str, Any]:
        return {"Members": [{"@odata.id": f"/redfish/v1/Chassis/{chassis_id}"}]}

    @app.get("/redfish/v1/Systems")
    def systems_col() -> dict[str, Any]:
        return {"Members": [{"@odata.id": f"/redfish/v1/Systems/{system_id}"}]}

    @app.get("/redfish/v1/Managers")
    def managers_col() -> dict[str, Any]:
        return {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]}

    @app.get(f"/redfish/v1/Chassis/{chassis_id}/Thermal")
    def thermal() -> dict[str, Any]:
        return {
            "Temperatures": [{"Name": "CPU1", "ReadingCelsius": state.r730_temp_c}],
            "Fans": [{"Name": "Fan1", "Reading": 4200}],
        }

    @app.get(f"/redfish/v1/Chassis/{chassis_id}/Power")
    def power() -> dict[str, Any]:
        return {
            "PowerControl": [{"PowerConsumedWatts": 175.0}],
            "PowerSupplies": [{"Name": "PS1", "Status": {"Health": "OK"}}],
        }

    @app.get(f"/redfish/v1/Systems/{system_id}")
    def system() -> dict[str, Any]:
        return {
            "Model": "ProLiant DL380 Gen10" if chassis_id == "1" else "PowerEdge R730",
            "Manufacturer": "HPE" if chassis_id == "1" else "Dell",
            "PowerState": "On",
            "Status": {"Health": "Critical" if state.r730_temp_c >= 85 else "OK"},
        }

    @app.get("/redfish/v1/Managers/1/LogServices/Sel/Entries")
    def sel() -> dict[str, Any]:
        return {"Members": []}

    return app


def make_unifi_app(state: MockInfraState) -> FastAPI:
    app = FastAPI()

    @app.get("/proxy/network/api/s/{site}/stat/health")
    def health(site: str) -> dict[str, Any]:
        return {
            "data": [
                {
                    "subsystem": "wan",
                    "active_wan": state.active_wan,
                    "wan1_up": state.wan1_up,
                    "wan2_up": state.wan2_up,
                    "latency_ms": 12.0 if state.wan1_up else 48.0,
                    "packet_loss_pct": 0.0,
                }
            ]
        }

    return app
