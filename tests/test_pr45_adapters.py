"""PR 45 review fixes in the adapters: a reading is reported only as far as the evidence goes."""

from __future__ import annotations

import json

import httpx
import pytest

import clawops.adapters.workstation as ws
from clawops.adapters.proxmox import ProxmoxAdapter
from clawops.adapters.storage_power import UpsAdapter, parse_upsc_output
from clawops.adapters.unifi import UnifiAdapter, WanState
from clawops.collector import CollectorEngine
from clawops.config import (
    ClawOpsConfig, ProxmoxTargetConfig, UnifiTargetConfig, UpsTargetConfig, WorkstationTargetConfig,
)
from clawops.store import StateStore
from clawops.tui import Fleet, answer


# --- finding 3: availability is a percentage over a period, not the current state of the backup link

def _unifi_adapter(status: str, wan2: dict, **fields) -> UnifiAdapter:
    body = {"data": [{"subsystem": "wan", "status": status, **fields, "uptime_stats": {
        "WAN": {"availability": 60.0, "downtime": 500} if status != "ok" else {"availability": 100.0, "uptime": 9000},
        "WAN2": wan2}}]}
    client = httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, json=body)), base_url="https://unifi.test")
    return UnifiAdapter(UnifiTargetConfig(url="https://unifi.test"), client=client)


def _unifi(status: str, wan2: dict):
    return _unifi_adapter(status, wan2).poll()


UNPROVEN = [
    {"availability": 60.0, "downtime": 500},
    {"availability": 60.0, "downtime": 500, "uptime": 9000},
    {"availability": 100.0},
    {"availability": 60.0, "uptime": "junk"},
    {"availability": 60.0, "uptime": 9000, "downtime": "junk"},
]


@pytest.mark.parametrize("wan2", UNPROVEN)
def test_primary_down_and_backup_not_proven_up_stays_critical(wan2) -> None:
    res = _unifi("error", wan2)
    assert res.status.value == "critical"
    assert res.metrics["wan2_up"] == "unknown"
    assert res.metrics["wan_state"] == WanState.DEGRADED.value and res.metrics["active_wan"] != "WAN2"
    assert "BOTH" not in res.summary and "not confirmed" in res.summary      # says what is known, not more


@pytest.mark.parametrize("wan2", UNPROVEN)
def test_healthy_primary_does_not_vouch_for_the_backup_link(wan2) -> None:
    res = _unifi("ok", wan2)
    assert res.metrics["wan_state"] == WanState.PRIMARY_HEALTHY.value
    assert res.metrics["wan2_up"] == "unknown" and res.metrics["dual_wan"] is True


def test_backup_link_with_current_uptime_is_up() -> None:
    for wan2 in ({"availability": 99.0, "uptime": 9000}, {"availability": 99.0, "uptime": 9000, "downtime": 0}):
        res = _unifi("error", wan2)
        assert res.metrics["wan2_up"] is True and res.metrics["wan_state"] == WanState.BACKUP_FAILOVER.value


@pytest.mark.parametrize(("status", "wan2", "fields", "locked"), [
    ("error", {"availability": 100}, {}, True),                                   # the backup may be carrying the traffic
    ("error", {"availability": 100}, {"active_wan": "WAN2"}, True),
    ("error", {"availability": 0}, {"active_wan": "WAN2", "wan2_up": False}, True),    # the gateway says it is on the backup
    ("error", {"availability": 99, "uptime": 9000}, {}, True),
    ("error", {"availability": 0}, {"wan2_up": False}, False),                      # both links down: nothing to lock down
    ("ok", {"availability": 100}, {}, False),
])
def test_lockdown_whenever_the_backup_may_carry_traffic(monkeypatch, tmp_path, status, wan2, fields, locked) -> None:
    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    reasons: list[str] = []
    engine = CollectorEngine(cfg, StateStore(tmp_path), lockdown_fn=lambda why: reasons.append(why) or True)
    monkeypatch.setattr(engine, "_build_adapters", lambda: [_unifi_adapter(status, wan2, **fields)])
    assert engine.poll_once(enable_llm_triage=False).lockdown_triggered is locked
    assert len(reasons) == int(locked)


# --- finding 4: hotspot sensors are judged against their own limit and stay visible

def _workstation(monkeypatch, junction: dict):
    payload = json.dumps({"amdgpu-pci-0300": {"edge": {"temp1_input": 80.0}, "junction": junction}})
    monkeypatch.setattr(ws, "_run_readonly", lambda cmd, timeout=4.0: (0, payload if cmd[0] == "sensors" else ""))
    monkeypatch.setattr(ws.shutil, "disk_usage", lambda _: type("U", (), {"used": 1, "total": 10})())
    return ws.WorkstationAdapter(WorkstationTargetConfig(enabled=True, name="ws")).poll()


@pytest.mark.parametrize(("junction", "status"), [
    ({"temp2_input": 118.0, "temp2_crit": 110.0}, "critical"),
    ({"temp2_input": 110.0}, "critical"),                              # no limit given: 110C
    ({"temp2_input": 101.0, "temp2_crit": 100.0}, "critical"),         # the chip's own, lower limit
    ({"temp2_input": 118.0, "temp2_crit": 65261.8}, "critical"),       # an implausible limit switches nothing off
    ({"temp2_input": 108.0, "temp2_crit": 110.0}, "healthy"),          # hot but within its rating
])
def test_hotspot_is_compared_with_its_own_limit(monkeypatch, junction, status) -> None:
    res = _workstation(monkeypatch, junction)
    assert res.status.value == status
    assert res.metrics["max_temp_c"] == 80.0                           # still not in the generic maximum
    assert res.metrics["hotspot_c"] == junction["temp2_input"]
    assert f"{junction['temp2_input']}C" in res.summary


def test_hotspot_fault_and_reading_reach_the_front_ends(monkeypatch, tmp_path) -> None:
    res = _workstation(monkeypatch, {"temp2_input": 118.0, "temp2_crit": 110.0})
    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    store = StateStore(tmp_path)
    store.record_snapshot(res.target_id, res.source, res.status.value, res.summary, {"metrics": res.metrics})
    out = answer(cfg, store, Fleet.read(cfg, store), "check node 1")
    assert "Hotspot sensor at its limit" in out["lines"] and "Hotspot 118°C" in out["details"]


# --- finding 5: an empty guest list may only mean the token cannot see the guests

def test_empty_guest_list_is_not_reported_as_zero_guests() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/status"):
            return httpx.Response(200, json={"data": {"cpu": 0.1, "memory": {"used": 1, "total": 2}, "uptime": 5}})
        return httpx.Response(200, json={"data": []})

    client = httpx.Client(transport=httpx.MockTransport(handler), base_url="https://pve.test:8006")
    res = ProxmoxAdapter(ProxmoxTargetConfig(name="pve", url="https://pve.test:8006", node="pve"), ClawOpsConfig(), client=client).poll()
    facts = {f["key"]: f["value"] for f in res.details["facts"]}
    assert facts["vms"] == facts["lxcs"] == "none visible to this token"


# --- finding 6: volt-amps are not watts, and an estimate says so

def test_apparent_power_is_not_reported_as_watts() -> None:
    parsed = parse_upsc_output("ups.status: OL\nups.power: 900\nups.load: 60\n")
    assert parsed["power_watts"] is None and parsed["apparent_power_va"] == 900.0
    metrics = UpsAdapter(UpsTargetConfig(enabled=True, name="u", ups_spec="u@127.0.0.1"),
                         run_fn=lambda _: (0, "ups.status: OL\nups.power: 900\nups.load: 60\n")).poll().metrics
    assert "power_watts" not in metrics and metrics["apparent_power_va"] == 900.0


@pytest.mark.parametrize(("line", "estimated"), [("ups.realpower.nominal: 1000", True), ("ups.realpower: 600", False)])
def test_load_based_power_is_marked_as_an_estimate(line, estimated) -> None:
    metrics = UpsAdapter(UpsTargetConfig(enabled=True, name="u", ups_spec="u@127.0.0.1"),
                         run_fn=lambda _: (0, f"ups.status: OL\nups.load: 60\n{line}\n")).poll().metrics
    assert metrics["power_watts"] == 600.0 and metrics["power_watts_estimated"] is estimated
