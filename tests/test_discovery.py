"""Device discovery, the generic target adapter and the setup CLI. Uses only loopback and documentation addresses."""

from __future__ import annotations

import http.server
import socket
import threading

import pytest
import yaml
from click.testing import CliRunner

from clawops import discovery
from clawops.adapters.base import HealthStatus
from clawops.cli import main as cli_main
from clawops.collector import CollectorEngine
from clawops.config import ClawOpsConfig, GenericProbeConfig, GenericTargetConfig, StorageConfig
from clawops.generic import GenericAdapter
from clawops.store import StateStore


# ----------------------------------------------------------------------------- helpers

class _Page(http.server.BaseHTTPRequestHandler):
    status = 200
    body = b"<html><head><title>Home Assistant</title></head></html>"

    def do_GET(self):  # noqa: N802
        self.send_response(type(self).status)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(type(self).body)

    def log_message(self, *_):
        pass


def serve(status: int = 200):
    handler = type("H", (_Page,), {"status": status})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ----------------------------------------------------------------------------- network guard

@pytest.mark.parametrize("text", ["8.8.8.0/24", "1.1.1.1", "0.0.0.0/0", "::1/128", "fe80::/64", "nonsense", "",  # privacy-ok
                                  "10.0.0.0/8", "192.168.0.0/16", "100.0.0.0/24", "127.0.0.0/24"])  # privacy-ok
def test_parse_network_refuses_public_huge_or_garbage(text):
    with pytest.raises(discovery.ScanError):
        discovery.parse_network(text)


@pytest.mark.parametrize("text", ["192.168.1.0/24", "10.1.2.0/23", "172.16.5.0/24", "100.64.1.0/24", "192.168.1.7"])  # privacy-ok
def test_parse_network_accepts_private(text):
    assert discovery.parse_network(text).num_addresses <= 1024


def test_loopback_only_with_internal_flag():
    with pytest.raises(discovery.ScanError):
        discovery.parse_network("127.0.0.1/32")
    assert discovery.parse_network("127.0.0.1/32", allow_loopback=True).num_addresses == 1


def test_plain_strips_control_characters_and_bounds_length():
    out = discovery.plain("a\x00b\x1b[31mred\n\tx", 80)
    assert "\x00" not in out and "\x1b" not in out and "\n" not in out and "\t" not in out
    assert len(discovery.plain("z" * 1000, 80)) == 80


# ----------------------------------------------------------------------------- classification

def ev(**kw):
    return discovery.Evidence(ip=kw.pop("ip", "192.0.2.5"), **kw)


@pytest.mark.parametrize("evidence,kind", [
    (ev(ports=[443], redfish={"Vendor": "HPE"}), "redfish"),
    (ev(ports=[8006], http={8006: {"title": "Proxmox Virtual Environment", "server": ""}}), "proxmox"),
    (ev(ports=[443], ipmi=True), "ipmi"),
    (ev(ports=[8443], http={8443: {"title": "UniFi Network", "server": ""}}), "unifi"),
    (ev(ports=[18445]), "clawops-node"),
    (ev(ports=[3493]), "ups"),
    (ev(ports=[11434], ollama=True), "ollama"),
    (ev(ports=[5000], http={5000: {"title": "Synology DiskStation", "server": ""}}), "nas"),
    (ev(ports=[80], http={80: {"title": "OPNsense", "server": ""}}), "router"),
    (ev(ports=[8123], http={8123: {"title": "Home Assistant", "server": ""}}), "home-assistant"),
    (ev(ports=[631]), "printer"),
    (ev(ports=[22], ssh_banner="OpenSSH_9.2p1 Debian"), "linux"),
    (ev(ports=[80], http={80: {"title": "x", "server": ""}}), "web"),
    (ev(ports=[]), "unknown"),
])
def test_classify(evidence, kind):
    assert discovery.classify(evidence)[0] == kind


def test_redfish_vendor_is_guessed_from_the_service_root():
    assert discovery._vendor_from_redfish({"Vendor": "Dell Inc."}) == "dell"
    assert discovery._vendor_from_redfish({"Product": "Integrated Lights-Out"}) == "hpe"
    assert discovery._vendor_from_redfish({"Name": "Mystery Box"}) == "auto"


def all_kinds():
    spec = [
        ([443], dict(redfish={"Vendor": "Dell"})),
        ([8006], dict(http={8006: {"title": "Proxmox VE", "server": ""}}, hostname="Hyper Visor!.lan")),
        ([443], dict(ipmi=True)), ([8443], dict(http={8443: {"title": "UniFi", "server": ""}})),
        ([18445], {}), ([3493], {}), ([11434], dict(ollama=True)),
        ([5000, 5001], dict(http={5000: {"title": "Synology", "server": ""}})), ([22], dict(ssh_banner="OpenSSH_9")),
        ([631], {}), ([80], dict(http={80: {"title": "hi", "server": ""}})), ([9100], {}),
    ]
    return [ev(ip=f"192.0.2.{i}", ports=p, **kw) for i, (p, kw) in enumerate(spec, start=2)]


def test_every_suggestion_is_a_loadable_config_with_safe_unique_names():
    devices = discovery.build_devices(all_kinds())
    names = [d.name for d in devices]
    assert len(set(names)) == len(names)
    for d in devices:
        assert discovery._SAFE_NAME.match(d.name), d.name
    cfg, needs, _ = discovery.build_config([discovery.Selection(d, d.name) for d in devices])
    ClawOpsConfig.model_validate(cfg)
    assert cfg["mode"] == "live"
    # only environment variable NAMES may appear, never values
    assert all(n.replace("_", "").isalnum() and n.upper() == n for n in needs)


def test_hostile_hostname_cannot_break_the_config():
    bad = ev(ports=[22], ssh_banner="OpenSSH", hostname="a\nname: pwned\n  - x'; rm -rf /")
    d = discovery.build_devices([bad])[0]
    assert discovery._SAFE_NAME.match(d.name)
    cfg, needs, notes = discovery.build_config([discovery.Selection(d, d.name)])
    assert yaml.safe_load(discovery.render_yaml(cfg, needs, notes)) == cfg
    with pytest.raises(ValueError):
        discovery.build_config([discovery.Selection(d, "bad name; rm")])


def test_single_sections_keep_first_only():
    two = discovery.build_devices([ev(ip="192.0.2.8", ports=[3493]), ev(ip="192.0.2.9", ports=[3493])])
    cfg, _, notes = discovery.build_config([discovery.Selection(d, d.name) for d in two])
    assert cfg["ups"]["ups_spec"].endswith("192.0.2.8") and any("Only one" in n for n in notes)


def test_merge_config_never_duplicates_or_overwrites():
    d = discovery.build_devices([ev(ip="192.0.2.8", ports=[22], ssh_banner="OpenSSH")])[0]
    new, _, _ = discovery.build_config([discovery.Selection(d, "box")])
    base = {"mode": "hybrid", "poll_interval_seconds": 30, "ups": {"enabled": True, "ups_spec": "ups@x"}}
    merged, added, _ = discovery.merge_config(base, new)
    assert merged["mode"] == "hybrid" and merged["poll_interval_seconds"] == 30 and added == ["generic_targets:box"]
    again, added2, skipped2 = discovery.merge_config(merged, new)
    assert added2 == [] and skipped2 == ["generic_targets:box"] and again == merged


# ----------------------------------------------------------------------------- probes and scan

def test_probes_find_and_read_a_real_local_service():
    srv = serve()
    try:
        port = srv.server_address[1]
        alive, ports = discovery.sweep_host("127.0.0.1", ports=(port, 1))
        assert alive and ports == [port]
        info, _ = discovery.http_peek("127.0.0.1", port)
        assert info["title"] == "Home Assistant" and info["status"] == "200"
        assert discovery.classify(discovery.Evidence(ip="127.0.0.1", ports=[8123], http={8123: info}))[0] == "home-assistant"
    finally:
        srv.shutdown()


def test_scan_returns_result_and_reports_progress(monkeypatch):
    monkeypatch.setattr(discovery, "sweep_host", lambda ip, **_: (ip.endswith(".1"), [22] if ip.endswith(".1") else []))
    monkeypatch.setattr(discovery, "fingerprint", lambda ip, ports: discovery.Evidence(ip=ip, ports=ports, ssh_banner="OpenSSH_9"))
    seen = []
    r = discovery.scan("127.0.0.0/29", allow_loopback=True, progress=lambda *a: seen.append(a))
    assert [d.ip for d in r.devices] == ["127.0.0.1"] and r.devices[0].kind == "linux"
    assert r.hosts_scanned == 6 and seen[0][0] == "Checking addresses" and seen[-1][0] == "Identifying devices"


def test_scan_can_be_cancelled(monkeypatch):
    cancel = threading.Event()
    cancel.set()
    monkeypatch.setattr(discovery, "sweep_host", lambda ip, **_: (True, [22]))
    assert discovery.scan("127.0.0.0/28", allow_loopback=True, cancel=cancel).truncated


def test_scan_refuses_public_range_before_touching_the_network(monkeypatch):
    monkeypatch.setattr(discovery, "sweep_host", lambda *a, **k: pytest.fail("must not probe"))
    with pytest.raises(discovery.ScanError):
        discovery.scan("8.8.8.0/24")


def test_redfish_root_requires_a_redfish_document(monkeypatch):
    monkeypatch.setattr(discovery, "http_peek", lambda ip, port, timeout=2.0, path="/": (
        {"status": "200"}, '{"RedfishVersion": "1.6.0", "Vendor": "Dell", "Product": "iDRAC"}'))
    assert discovery.redfish_root("192.0.2.1")["Vendor"] == "Dell"
    monkeypatch.setattr(discovery, "http_peek", lambda *a, **k: ({"status": "200"}, "<html>not json</html>"))
    assert discovery.redfish_root("192.0.2.1") is None
    monkeypatch.setattr(discovery, "http_peek", lambda *a, **k: ({"status": "200"}, '{"hello": 1}'))
    assert discovery.redfish_root("192.0.2.1") is None


def test_ipmi_ping_recognises_an_rmcp_pong_only():
    for reply, expected in ((bytes.fromhex("0600ff0600000011be00000000"), True), (b"garbage!!!!", False)):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]

        def answer(s=srv, r=reply):
            _, addr = s.recvfrom(64)
            s.sendto(r, addr)
        threading.Thread(target=answer, daemon=True).start()
        assert discovery.ipmi_present("127.0.0.1", timeout=1.0, port=port) is expected
        srv.close()
    assert discovery.ipmi_present("127.0.0.1", timeout=0.2, port=free_port()) is False


def test_ssh_banner_only_accepts_ssh_greetings():
    for greeting, expected in ((b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n", "OpenSSH_9.2p1 Debian-2"), (b"HTTP/1.1 200 OK\r\n", "")):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)

        def serve_once(s=srv, g=greeting):
            conn, _ = s.accept()
            conn.sendall(g)
            conn.close()
        threading.Thread(target=serve_once, daemon=True).start()
        assert discovery.ssh_banner("127.0.0.1", timeout=1.0, port=srv.getsockname()[1]) == expected
        srv.close()


# ----------------------------------------------------------------------------- generic adapter

def target(*probes, **kw):
    return GenericTargetConfig(name="box", host="127.0.0.1", probes=list(probes), **kw)


def test_generic_probe_config_is_validated():
    with pytest.raises(ValueError):
        GenericProbeConfig(kind="tcp")
    with pytest.raises(ValueError):
        GenericProbeConfig(kind="http", url="ftp://x")
    with pytest.raises(ValueError):
        GenericProbeConfig(kind="tcp", port=22, url="http://x")
    with pytest.raises(ValueError):
        GenericTargetConfig(name="../x", host="h", probes=[GenericProbeConfig(kind="tcp", port=22)])
    with pytest.raises(ValueError):
        GenericTargetConfig(name="ok", host="bad host;", probes=[GenericProbeConfig(kind="tcp", port=22)])


def test_generic_adapter_healthy_degraded_critical():
    srv = serve()
    port = srv.server_address[1]
    dead = free_port()
    try:
        up = GenericProbeConfig(kind="tcp", port=port, timeout_s=1)
        web = GenericProbeConfig(kind="http", url=f"http://127.0.0.1:{port}/", timeout_s=2)
        down = GenericProbeConfig(kind="tcp", port=dead, timeout_s=1)
        healthy = GenericAdapter(target(up, web)).poll()
        assert healthy.status == HealthStatus.HEALTHY and healthy.metrics["checks_ok"] == 2
        assert healthy.source == "generic" and not healthy.logs
        degraded = GenericAdapter(target(up, down)).poll()
        assert degraded.status == HealthStatus.DEGRADED and "1 of 2" in degraded.summary and degraded.logs
        critical = GenericAdapter(target(down)).poll()
        assert critical.status == HealthStatus.CRITICAL and critical.metrics["reachable"] is False
        optional = GenericProbeConfig(kind="tcp", port=dead, required=False, timeout_s=1)
        assert GenericAdapter(target(up, optional)).poll().status == HealthStatus.HEALTHY
    finally:
        srv.shutdown()


def test_generic_http_5xx_is_a_failure_and_4xx_is_alive():
    for status, expected in ((503, HealthStatus.CRITICAL), (401, HealthStatus.HEALTHY), (404, HealthStatus.HEALTHY)):
        srv = serve(status)
        try:
            probe = GenericProbeConfig(kind="http", url=f"http://127.0.0.1:{srv.server_address[1]}/", timeout_s=2)
            assert GenericAdapter(target(probe)).poll().status == expected
        finally:
            srv.shutdown()


def test_generic_adapter_does_not_follow_redirects_or_send_credentials():
    seen = {}

    class Redirect(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen["auth"] = self.headers.get("Authorization")
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/x")
            self.end_headers()

        def log_message(self, *_):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        probe = GenericProbeConfig(kind="http", url=f"http://127.0.0.1:{srv.server_address[1]}/", timeout_s=2)
        assert GenericAdapter(target(probe)).poll().status == HealthStatus.HEALTHY
        assert seen["auth"] is None
    finally:
        srv.shutdown()


def test_collector_polls_generic_targets_and_records_them(tmp_path):
    srv = serve()
    try:
        cfg = ClawOpsConfig(storage=StorageConfig(data_dir=tmp_path), workstation={"enabled": False},
                            generic_targets=[target(GenericProbeConfig(kind="tcp", port=srv.server_address[1], timeout_s=1))])
        store = StateStore(data_dir=tmp_path)
        report = CollectorEngine(cfg, store).poll_once(enable_llm_triage=False)
        assert [s.target_id for s in report.snapshots] == ["box"] and report.llm_calls_made == 0
        assert store.latest_snapshots()[0]["source"] == "generic"
    finally:
        srv.shutdown()


# ----------------------------------------------------------------------------- CLI

def fake_result(items, monitored=None):
    devs = discovery.build_devices(list(items), monitored or set())
    return discovery.ScanResult(network="192.0.2.0/24", hosts_scanned=254, alive=len(devs), seconds=0.1, devices=devs)


def test_cli_discover_refuses_a_public_range():
    r = CliRunner().invoke(cli_main, ["discover", "--network", "8.8.8.0/24"])
    assert r.exit_code != 0 and "private" in r.output.lower()


def test_cli_setup_writes_then_flags_known_devices(tmp_path, monkeypatch):
    out = tmp_path / "local.yaml"
    items = [ev(ip="192.0.2.8", ports=[22], ssh_banner="OpenSSH_9", hostname="pi"), ev(ip="192.0.2.9", ports=[631])]
    monkeypatch.setattr(discovery, "scan", lambda net, **kw: fake_result(items, kw.get("monitored_hosts")))
    runner = CliRunner()
    r = runner.invoke(cli_main, ["setup", "--network", "192.168.50.0/24", "--yes", "--output", str(out)])  # privacy-ok
    assert r.exit_code == 0, r.output
    cfg = yaml.safe_load(out.read_text(encoding="utf-8"))
    ClawOpsConfig.model_validate(cfg)
    assert {t["name"] for t in cfg["generic_targets"]} == {"pi", "printer-9"}
    before = out.read_text(encoding="utf-8")
    r2 = runner.invoke(cli_main, ["setup", "--network", "192.168.50.0/24", "--yes", "--output", str(out)])  # privacy-ok
    assert r2.exit_code == 0 and "already monitored" in r2.output and out.read_text(encoding="utf-8") == before


def test_cli_setup_refuses_to_overwrite_an_invalid_config(tmp_path, monkeypatch):
    out = tmp_path / "local.yaml"
    out.write_text("mode: nonsense\n", encoding="utf-8")
    monkeypatch.setattr(discovery, "scan", lambda *a, **k: pytest.fail("must not scan"))
    r = CliRunner().invoke(cli_main, ["setup", "--network", "192.168.50.0/24", "--yes", "--output", str(out)])  # privacy-ok
    assert r.exit_code != 0 and out.read_text(encoding="utf-8") == "mode: nonsense\n"
