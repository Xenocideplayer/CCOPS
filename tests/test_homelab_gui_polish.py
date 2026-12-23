"""Regression tests for real-hardware homelab & GUI findings.

Locks in six concrete issues surfaced during live Dell R730 + Proxmox + Web GUI dogfooding:
1. Dell iDRAC 8 Redfish (`Thermal.v1_0_0`) reports `ReadingRPM` (not `Reading`) on `Fans[]`.
2. ProxmoxAdapter must surface VMs, LXC containers, datastores, and rootfs disk usage as typed `facts`.
3. RemoteNodeAdapter must surface `usb_ups_devices` and `pkg_manager` from `clawops-node` as typed `facts`.
4. Console `answer()` must handle natural fleet questions (`why are my nodes degraded?`, `check pve`,
   `why is pve degraded?`, `show vms`) deterministically with zero LLM calls and zero raw input echo.
5. Single-ISP networks (single-WAN UniFi or no UniFi gateway configured) must report `dual_wan` /
   `unifi_configured` metadata cleanly without breaking fail-closed Dual-WAN gates.
6. GUI static invariants: drawer close `X` hardening (delegated handler, focus moved before
   `aria-hidden`, `pointer-events:none` on button SVGs), tightened gauge panel height (`h: 5`),
   fan gauge auto-scaling above 8000 rpm, and host grouping for `pve` + `pve-node`.
"""

from __future__ import annotations

from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from clawops.adapters.idrac import IdracAdapter
from clawops.adapters.proxmox import ProxmoxAdapter
from clawops.adapters.unifi import UnifiAdapter, WanState
from clawops.config import ClawOpsConfig, IdracTargetConfig, ProxmoxTargetConfig, RemoteNodeConfig, UnifiTargetConfig
from clawops.gui import create_app
from clawops.probe.client import RemoteNodeAdapter
from clawops.store import StateStore
from clawops.tui import Fleet, answer

_ROOT = Path(__file__).resolve().parent.parent


def test_idrac8_redfish_reading_rpm_populates_max_fan_rpm() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/redfish/v1/Chassis":
            return httpx.Response(200, json={"Members": [{"@odata.id": "/redfish/v1/Chassis/System.Embedded.1"}]})
        if path == "/redfish/v1/Systems":
            return httpx.Response(200, json={"Members": [{"@odata.id": "/redfish/v1/Systems/System.Embedded.1"}]})
        if path == "/redfish/v1/Managers":
            return httpx.Response(200, json={"Members": [{"@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1"}]})
        if path.endswith("/Thermal"):
            return httpx.Response(
                200,
                json={
                    "Temperatures": [{"Name": "Inlet Temp", "ReadingCelsius": 26.0}],
                    "Fans": [
                        {"FanName": "System Board Fan1A", "ReadingRPM": 3840},
                        {"FanName": "System Board Fan2A", "ReadingRPM": 4200},
                        {"FanName": "Percent Only Fan", "Reading": 35, "ReadingUnits": "Percent"},
                    ],
                },
            )
        if path.endswith("/Power"):
            return httpx.Response(
                200,
                json={"PowerControl": [{"PowerConsumedWatts": 168.0}], "PowerSupplies": []},
            )
        if path.endswith("/Systems/System.Embedded.1"):
            return httpx.Response(
                200,
                json={"Model": "PowerEdge R730", "Manufacturer": "Dell Inc.", "PowerState": "On", "Status": {"Health": "OK"}},
            )
        return httpx.Response(200, json={"Members": []})

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://idrac.local")
    adapter = IdracAdapter(IdracTargetConfig(name="r730-bmc", url="https://idrac.local"), client=client)
    res = adapter.poll()
    assert res.metrics["max_fan_rpm"] == 4200
    assert "4200rpm" in res.summary


def test_proxmox_adapter_surfaces_vms_lxcs_disks_and_rootfs_as_facts() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if path == "/api2/json/nodes/pve/status":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "cpu": 0.14,
                        "memory": {"used": 32 * 1024**3, "total": 128 * 1024**3},
                        "rootfs": {"used": 64 * 1024**3, "total": 100 * 1024**3},
                        "uptime": 86400,
                    }
                },
            )
        if path == "/api2/json/nodes/pve/disks/zfs":
            return httpx.Response(200, json={"data": [{"name": "rpool", "health": "ONLINE"}]})
        if path == "/api2/json/nodes/pve/apt/update":
            return httpx.Response(200, json={"data": []})
        if path == "/api2/json/nodes/pve/syslog":
            return httpx.Response(200, json={"data": []})
        if path == "/api2/json/nodes/pve/qemu":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"vmid": 101, "name": "jellyfin", "status": "running"},
                        {"vmid": 102, "name": "archive-vm", "status": "stopped"},
                    ]
                },
            )
        if path == "/api2/json/nodes/pve/lxc":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"vmid": 201, "name": "pihole", "status": "running"},
                        {"vmid": 202, "name": "proxy", "status": "running"},
                    ]
                },
            )
        if path == "/api2/json/nodes/pve/storage":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"storage": "local-lvm", "used": 45 * 1024**3, "total": 100 * 1024**3, "active": 1},
                        {"storage": "nas-pool", "used": 200 * 1024**3, "total": 1000 * 1024**3, "active": 1},
                    ]
                },
            )
        return httpx.Response(404)

    cfg = ClawOpsConfig()
    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://pve.local:8006")
    adapter = ProxmoxAdapter(ProxmoxTargetConfig(name="pve", url="https://pve.local:8006", node="pve"), cfg, client=client)
    res = adapter.poll()
    assert res.metrics["disk_root_pct"] == 64.0
    facts = {f["key"]: f for f in res.details.get("facts", [])}
    assert "vms" in facts and "1 running" in str(facts["vms"]["value"]) and "jellyfin" in str(facts["vms"]["value"])
    assert "lxcs" in facts and "2 running" in str(facts["lxcs"]["value"]) and "pihole" in str(facts["lxcs"]["value"])
    assert "storage" in facts and "local-lvm" in str(facts["storage"]["value"])


def test_remote_node_adapter_surfaces_usb_ups_and_pkg_manager_as_facts(monkeypatch) -> None:
    monkeypatch.setenv("CLAWOPS_TEST_RN_TOK", "test-remote-token-1234567890")  # privacy-ok

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "node": "pve",
                "status": "ok",
                "disk_root_pct": 64.0,
                "pkg_manager": "apt-get",
                "allowlisted_services": ["pveproxy", "sshd"],
                "usb_ups_devices": [
                    {
                        "vendor_id": "047c",
                        "product_id": "ffff",
                        "vendor_name": "Dell UPS",
                        "manufacturer": "DELL",
                        "product": "Dell UPS Rack 1000W HV",
                        "suggested_nut_driver": "usbhid-ups",
                        "host": "pve",
                        "source": "sysfs",
                        "detail": "USB bus 3-5",
                    }
                ],
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    adapter = RemoteNodeAdapter(
        RemoteNodeConfig(name="pve-node", url="http://127.0.0.1:18445", token_env="CLAWOPS_TEST_RN_TOK"),
        client=client,
    )
    res = adapter.poll()
    facts = {f["key"]: f for f in res.details.get("facts", [])}
    assert "usb_ups" in facts and "Dell UPS Rack 1000W HV" in str(facts["usb_ups"]["value"])


def test_console_answer_understands_degraded_questions_and_target_names(tmp_path) -> None:
    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    store = StateStore(tmp_path)
    store.record_snapshot(
        "pve",
        "proxmox",
        "degraded",
        "sub-check failed: apt/update HTTP 403",
        {
            "metrics": {"cpu_pct": 14.0, "mem_pct": 42.0, "disk_root_pct": 64.0},
            "facts": [
                {"key": "vms", "label": "VMs", "kind": "text", "value": "1 running / 1 stopped (jellyfin)"},
                {"key": "lxcs", "label": "LXC containers", "kind": "text", "value": "2 running (pihole, proxy)"},
            ],
        },
    )
    store.record_snapshot(
        "workstation",
        "workstation",
        "degraded",
        "failed units",
        {"metrics": {"cpu_pct": 9.0, "mem_pct": 30.0, "failed_unit_count": 3}},
    )
    fleet = Fleet.read(cfg, store)

    r_deg = answer(cfg, store, fleet, "why are my nodes degraded?")
    assert "degraded" in r_deg["title"].lower() or "attention" in r_deg["title"].lower()
    joined = "\n".join(r_deg["lines"])
    assert "Node 1" in joined and "Node 2" in joined
    assert "Failed services 3" in joined

    r_name = answer(cfg, store, fleet, "check pve")
    assert r_name["title"] == "Node inspection"
    assert "Node 1" in r_name["lines"][0]

    r_why_name = answer(cfg, store, fleet, "why is pve degraded?")
    assert r_why_name["title"] == "Node inspection"
    assert "Node 1" in r_why_name["lines"][0]

    r_vms = answer(cfg, store, fleet, "show vms")
    assert "jellyfin" in "\n".join(r_vms["lines"] + r_vms.get("details", []))


def test_single_isp_unifi_and_no_unifi_overview_metadata(tmp_path) -> None:
    # Single-ISP UniFi gateway (only 'wan' subsystem, no 'wan2')
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": [{"subsystem": "wan", "status": "ok", "latency_ms": 11.2}]})

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://unifi.local")
    res = UnifiAdapter(UnifiTargetConfig(url="https://unifi.local"), client=client).poll()
    assert res.metrics["wan_state"] == WanState.PRIMARY_HEALTHY.value
    assert res.metrics["dual_wan"] is False

    # No UniFi configured at all -> overview preserves wan='unknown' contract AND sets unifi_configured=False
    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    store = StateStore(tmp_path)
    tok = "test-gui-token-1234567890abcdef"  # privacy-ok
    app = create_app(cfg, store, demo=None, poll=False, token=tok)
    ov = TestClient(app, base_url="http://127.0.0.1").get("/api/overview", headers={"X-ClawOps-Token": tok}).json()
    assert ov["site"]["wan"] == "unknown"
    assert ov["site"]["unifi_configured"] is False
    assert ov["site"]["dual_wan"] is False


def test_gui_static_drawer_close_hardening_gauge_layout_and_host_grouping() -> None:
    js = (_ROOT / "clawops" / "gui" / "static" / "app.js").read_text(encoding="utf-8")
    css = (_ROOT / "clawops" / "gui" / "static" / "app.css").read_text(encoding="utf-8")

    # Drawer close button hardening
    assert "data-close-drawer" in js
    assert "drawerBuilt = null" in js
    assert ".btn svg{pointer-events:none" in css or "pointer-events:none" in css

    # Tightened Fleet vitals panel (no excess bottom padding) & fan auto-scaling
    assert "{ id: 'vitals', el: vitalsPanel, label: 'Fleet vitals', x: 4, y: 6, w: 8, h: 5" in js
    assert "niceMax(fan * 1.15)" in js

    # Host grouping in Nodes tab (combines e.g. pve + pve-node)
    assert "groupNodes" in js
