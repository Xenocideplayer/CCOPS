"""Audit 6 repros: clawops/adapters/* (idrac, proxmox, unifi, headscale, storage_power, workstation).

Oracle: the real adapters talking to real local HTTP servers (stdlib), or fed realistic
tool output. The recurring invariant: a probe that failed, returned nothing, or returned an
unrecognised shape must never be reported HEALTHY / PRIMARY_HEALTHY / on_battery=False,
because those states gate updates. Each test FAILS (RED) until fixed. See docs/AUDIT_LOG.md D1-D8.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import clawops.adapters.workstation as ws
from clawops.adapters.base import HealthStatus
from clawops.adapters.headscale import HeadscaleAdapter
from clawops.adapters.idrac import IdracAdapter
from clawops.adapters.proxmox import ProxmoxAdapter
from clawops.adapters.storage_power import parse_perccli_json, parse_smartctl_json, parse_upsc_output
from clawops.adapters.unifi import UnifiAdapter, WanState
from clawops.config import (
    ClawOpsConfig,
    HeadscaleTargetConfig,
    IdracTargetConfig,
    ProxmoxTargetConfig,
    UnifiTargetConfig,
    WorkstationTargetConfig,
)


class Srv:
    """Tiny real HTTP server: routes = {path: (status, json_body)}; records every request."""

    def __init__(self, routes):
        self.routes, self.seen = routes, []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                path = self.path.split("?")[0]
                outer.seen.append((path, self.headers.get("Authorization")))
                code, body = outer.routes.get(path, (404, {"error": "nf"}))
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_POST = do_GET

            def log_message(self, *a):
                pass

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()


def redfish_routes(thermal, power, system, chassis_member="/redfish/v1/Chassis/1"):
    return {
        "/redfish/v1/Chassis": (200, {"Members": [{"@odata.id": chassis_member}]}),
        "/redfish/v1/Systems": (200, {"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]}),
        "/redfish/v1/Managers": (200, {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]}),
        "/redfish/v1/Chassis/1/Thermal": (200, thermal),
        "/redfish/v1/Chassis/1/Power": (200, power),
        "/redfish/v1/Systems/1": (200, system),
    }


def poll_redfish(srv, monkeypatch):
    monkeypatch.setenv("BMC_USER", "test-user")
    monkeypatch.setenv("BMC_PASS", "test-pass")
    return IdracAdapter(IdracTargetConfig(name="bmc", transport="redfish", url=srv.url)).poll()


# D1: idrac.py:272-274 turns a failed ipmitool call into "" and the parsers turn "" into
# max_temp=0 / no faults, so an unreachable or unauthenticated BMC is reported HEALTHY.
@pytest.mark.parametrize("rc,out", [(1, ""), (0, "")])
def test_d1_ipmi_failure_or_empty_output_is_not_healthy(rc, out):
    adapter = IdracAdapter(
        IdracTargetConfig(name="r710", transport="ipmi", ipmitool_host="bmc.invalid"),
        ipmi_runner=lambda cmd: (rc, out),
    )
    assert adapter.poll().status != HealthStatus.HEALTHY


# D2: idrac.py:61-62 silently discards temperature readings of 150 C or more.
def test_d2_ipmi_out_of_range_temperature_is_not_ignored():
    sdr = "CPU1 Temp | 0Eh | ok | 3.1 | 180 degrees C\n"
    chassis = "System Power         : on\n"

    def runner(cmd):
        return 0, sdr if cmd[:2] == ["sdr", "type"] and cmd[2] == "Temperature" else (chassis if cmd[0] == "chassis" else "")

    adapter = IdracAdapter(
        IdracTargetConfig(name="r710", transport="ipmi", ipmitool_host="bmc.invalid"), ipmi_runner=runner
    )
    assert adapter.poll().status != HealthStatus.HEALTHY


# D3: idrac.py:210-214 treats Health=null (an Absent PSU bay) as a fault -> false CRITICAL,
# which would block all updates.
def test_d3_absent_psu_is_not_critical(monkeypatch):
    power = {
        "PowerControl": [{"PowerConsumedWatts": 180}],
        "PowerSupplies": [
            {"Name": "PS1", "Status": {"State": "Enabled", "Health": "OK"}},
            {"Name": "PS2", "Status": {"State": "Absent", "Health": None}},
        ],
    }
    thermal = {"Temperatures": [{"ReadingCelsius": 40}], "Fans": [{"Reading": 3000}]}
    with Srv(redfish_routes(thermal, power, {"Status": {"Health": "OK"}, "PowerState": "On"})) as srv:
        assert poll_redfish(srv, monkeypatch).status != HealthStatus.CRITICAL


# D4: idrac.py:191-217 defaults every missing field to a healthy value, so empty bodies = HEALTHY.
def test_d4_empty_redfish_bodies_are_not_healthy(monkeypatch):
    with Srv(redfish_routes({}, {}, {})) as srv:
        assert poll_redfish(srv, monkeypatch).status != HealthStatus.HEALTHY


# D5: idrac.py:150-151 uses the BMC-supplied @odata.id as a URL; an absolute URL makes httpx
# send the request (with the BMC credentials) to another host.
def test_d5_redfish_member_uri_cannot_redirect_credentials_off_host(monkeypatch):
    with Srv({}) as evil:
        thermal = {"Temperatures": [{"ReadingCelsius": 40}]}
        routes = redfish_routes(thermal, {}, {}, chassis_member=f"{evil.url}/redfish/v1/Chassis/1")
        with Srv(routes) as bmc:
            poll_redfish(bmc, monkeypatch)
        assert evil.seen == [], f"credentials/requests sent to another host: {evil.seen}"


# D6: unifi.py:55-62 defaults wan1_up/wan2_up to True, so a response with no WAN subsystem
# is reported PRIMARY_HEALTHY, which is the signal that allows updates.
def test_d6_unifi_without_wan_data_is_not_primary_healthy():
    with Srv({"/proxy/network/api/s/default/stat/health": (200, {"data": []})}) as srv:
        state = UnifiAdapter(UnifiTargetConfig(url=srv.url)).current_wan_state()
    assert state != WanState.PRIMARY_HEALTHY


def test_d6b_unifi_traffic_on_wan2_is_not_primary_healthy():
    body = {"data": [{"subsystem": "wan", "active_wan": "WAN2", "wan1_up": True, "wan2_up": True}]}
    with Srv({"/proxy/network/api/s/default/stat/health": (200, body)}) as srv:
        state = UnifiAdapter(UnifiTargetConfig(url=srv.url)).current_wan_state()
    assert state != WanState.PRIMARY_HEALTHY


# D7: headscale.py:62 `.get("nodes", [])` makes an error/empty body "mesh healthy (0/0)".
def test_d7_headscale_body_without_nodes_is_not_healthy():
    with Srv({"/api/v1/node": (200, {"message": "unexpected"})}) as srv:
        res = HeadscaleAdapter(HeadscaleTargetConfig(url=srv.url)).poll()
    assert res.status != HealthStatus.HEALTHY


# D8: storage_power.py:20-21 float() on a non-numeric value raises before the OB signal is returned.
def test_d8_upsc_parser_survives_bad_battery_values():
    res = parse_upsc_output("ups.status: OB DISCHRG\nbattery.charge: n/a\nbattery.runtime: n/a\n")
    assert res["on_battery"] is True


# D9: storage_power.py:41-43,76 report healthy when the tool returned an error document.
def test_d9_perccli_failure_document_is_not_healthy():
    failure = {"Controllers": [{"Command Status": {"CLI Version": "x", "Status": "Failure", "Description": "No Controller found"}}]}
    assert parse_perccli_json(json.dumps(failure))["healthy"] is False


def test_d9b_smartctl_open_failure_is_not_healthy():
    failure = {"smartctl": {"exit_status": 2, "messages": [{"string": "Smartctl open device: /dev/sdz failed", "severity": "error"}]}}
    assert parse_smartctl_json(json.dumps(failure))["healthy"] is False


def test_d9c_nvme_at_end_of_life_is_not_healthy():
    data = {"smart_status": {"passed": True}, "nvme_smart_health_information_log": {"percentage_used": 100, "media_errors": 0}}
    assert parse_smartctl_json(json.dumps(data))["healthy"] is False


# D10: workstation.py:117-129 ignores every probe's exit code; if systemctl and journalctl
# could not run, the workstation is reported HEALTHY with "failed_units=0".
def test_d10_workstation_with_failed_probes_is_not_healthy(monkeypatch):
    monkeypatch.setattr(ws, "_run_readonly", lambda cmd, timeout=4.0: (127, ""))
    res = ws.WorkstationAdapter(WorkstationTargetConfig()).poll()
    assert res.status != HealthStatus.HEALTHY


# D11: proxmox.py:66-77 skips a sub-check whose API call returned non-200, so a token without
# permission to read ZFS or apt state still yields HEALTHY.
def test_d11_proxmox_failed_zfs_check_is_not_silently_healthy():
    routes = {
        "/api2/json/nodes/pve1/status": (200, {"data": {"cpu": 0.1, "memory": {"used": 1, "total": 10}, "uptime": 5}}),
        "/api2/json/nodes/pve1/disks/zfs": (403, {"errors": "permission denied"}),
        "/api2/json/nodes/pve1/apt/update": (200, {"data": []}),
        "/api2/json/nodes/pve1/syslog": (200, {"data": []}),
    }
    with Srv(routes) as srv:
        res = ProxmoxAdapter(ProxmoxTargetConfig(name="pve", url=srv.url), ClawOpsConfig()).poll()
    assert res.status != HealthStatus.HEALTHY


# D12: proxmox.py:169 get_canary_health() defaults healthy=True, crashes on non-dict bodies and
# raises on connection errors. state_machine.py:138 calls it right after deploy with no guard,
# so these paths skip the auto-rollback.
def canary_adapter(url):
    cfg = ProxmoxTargetConfig(name="pve", url=url, canary_service_url=f"{url}/canary")
    return ProxmoxAdapter(cfg, ClawOpsConfig())


def test_d12_canary_200_without_healthy_flag_is_not_healthy():
    with Srv({"/canary/health": (200, {"version": "v2"})}) as srv:
        healthy, _ = canary_adapter(srv.url).get_canary_health()
    assert healthy is False


def test_d12b_canary_non_object_body_does_not_raise():
    with Srv({"/canary/health": (200, ["ok"])}) as srv:
        healthy, _ = canary_adapter(srv.url).get_canary_health()
    assert healthy is False


def test_d12c_canary_unreachable_returns_unhealthy_instead_of_raising():
    healthy, _ = canary_adapter("http://127.0.0.1:9").get_canary_health()
    assert healthy is False
