"""Tests for gateway-first discovery, UniFi topology hints, secure secret storage, and real-BMC fingerprints."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from clawops import discovery, gateway_discovery, setup_cli
from clawops.cli import main as cli_main


def test_classify_real_hardware_idrac_unifi_controller_vs_ap_and_windows_ssh() -> None:
    # 1. Real Dell iDRAC 8 Redfish response (Vendor is empty/null, Server='iDRAC/8', Product='Integrated Dell...')
    ev_idrac_rf = discovery.Evidence(
        ip="192.0.2.120",
        ports=[22, 80, 443],
        ssh_banner="OpenSSH_7.4",
        redfish={
            "Product": "Integrated Dell Remote Access Controller",
            "Name": "Root Service",
            "RedfishVersion": "1.4.0",
            "Vendor": "",
            "Server": "iDRAC/8",
        },
    )
    kind, vendor, conf, _detail, _lines = discovery.classify(ev_idrac_rf)
    assert (kind, vendor, conf) == ("redfish", "dell", "high")

    # 2. Dell iDRAC 8 HTTP header fallback when Redfish timed out
    ev_idrac_hdr = discovery.Evidence(
        ip="192.0.2.109",
        ports=[22, 80, 443],
        ssh_banner="OpenSSH_7.4",
        http={443: {"status": "200", "server": "iDRAC/8", "title": ""}},
        redfish=None,
    )
    assert discovery.classify(ev_idrac_hdr)[:3] == ("redfish", "dell", "high")

    # 3. UniFi OS gateway -> high-confidence 'unifi' controller; AP/camera with 'Ubiquiti' title -> 'unifi-device'
    ev_gw = discovery.Evidence(
        ip="192.0.2.118",
        ports=[80, 443, 8080, 8443],
        http={443: {"status": "200", "server": "nginx", "title": "UniFi OS"}},
        gateway_ip="192.0.2.118",
    )
    assert discovery.classify(ev_gw)[:3] == ("unifi", "ubiquiti", "high")

    ev_ap = discovery.Evidence(
        ip="192.0.2.6",
        ports=[80, 443],
        http={443: {"status": "200", "server": "", "title": "Ubiquiti"}},
        gateway_ip="192.0.2.118",
    )
    assert discovery.classify(ev_ap)[:3] == ("unifi-device", "ubiquiti", "medium")

    # 4. OpenSSH_for_Windows banner -> 'windows', NOT 'linux'
    ev_win = discovery.Evidence(
        ip="192.0.2.213",
        ports=[22],
        ssh_banner="OpenSSH_for_Windows_9.5",
    )
    assert discovery.classify(ev_win)[:3] == ("windows", "microsoft", "medium")


def test_secure_secret_store_chmod_600_atomic_and_env_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sec_file = tmp_path / "clawops" / "secrets.env"
    gateway_discovery.save_secret("UNIFI_API_KEY", "test-unifi-key-123456", path=sec_file)

    assert sec_file.exists()
    if os.name != "nt":
        assert stat.S_IMODE(sec_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(sec_file.parent.stat().st_mode) == 0o700

    assert gateway_discovery.load_secrets(sec_file) == {"UNIFI_API_KEY": "test-unifi-key-123456"}  # privacy-ok
    monkeypatch.delenv("UNIFI_API_KEY", raising=False)
    assert gateway_discovery.resolve_secret("UNIFI_API_KEY", sec_file) == "test-unifi-key-123456"

    # Process environment takes precedence over saved file
    monkeypatch.setenv("UNIFI_API_KEY", "override-env-value")
    assert gateway_discovery.resolve_secret("UNIFI_API_KEY", sec_file) == "override-env-value"

    # Reject bad variable names and control characters
    with pytest.raises(ValueError):
        gateway_discovery.save_secret("bad-name", "val", path=sec_file)
    with pytest.raises(ValueError):
        gateway_discovery.save_secret("GOOD_NAME", "line1\nline2", path=sec_file)


def test_query_unifi_topology_extracts_local_domain_subnets_and_scored_hints() -> None:
    gw = gateway_discovery.GatewayInfo(
        ip="192.168.1.118",  # privacy-ok
        vendor="unifi",
        label="UniFi OS Gateway / Controller",
        url="https://192.168.1.118",  # privacy-ok
        port=443,
        title="UniFi OS",
        supported_topology=True,
        default_secret_env="UNIFI_API_KEY",
    )

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("X-API-KEY") == "ro-unifi-key"
        if req.url.path.endswith("/rest/networkconf"):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"domain_name": "homelab.local", "ip_subnet": "192.168.1.1/24"},  # privacy-ok
                        {"domain_name": "", "ip_subnet": "8.8.8.0/24"},  # public -> must be ignored
                    ]
                },
            )
        if req.url.path.endswith("/stat/device"):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"ip": "192.168.1.118", "name": "UDM-Pro", "type": "udm"},  # privacy-ok
                        {"ip": "192.168.1.6", "name": "U6-LR-Office", "type": "uap"},  # privacy-ok
                    ]
                },
            )
        if req.url.path.endswith("/stat/sta"):
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"ip": "192.168.1.120", "hostname": "idrac-r730-1", "oui": "Dell Inc.", "network": "LAN"},  # privacy-ok
                        {"ip": "192.168.1.9", "name": "pve-r730-1", "oui": "Dell Inc.", "os_name": "Proxmox"},  # privacy-ok
                        {"ip": "192.168.1.213", "hostname": "desktop-win", "os_name": "Windows 11"},  # privacy-ok
                    ]
                },
            )
        if req.url.path.endswith("/rest/user"):
            return httpx.Response(200, json={"data": []})
        return httpx.Response(404)

    with httpx.Client(base_url=gw.url, transport=httpx.MockTransport(handler)) as client:
        topo = gateway_discovery.query_unifi_topology(gw, "ro-unifi-key", client=client)

    assert topo.local_domain == "homelab.local"
    assert topo.subnets == ["192.168.1.0/24"]  # privacy-ok
    assert topo.hints["192.168.1.118"].likely_kind == "unifi"  # privacy-ok
    assert topo.hints["192.168.1.6"].likely_kind == "unifi-device"  # privacy-ok
    assert topo.hints["192.168.1.120"].likely_kind == "redfish"  # privacy-ok
    assert topo.hints["192.168.1.120"].probability >= 0.9  # privacy-ok
    assert topo.hints["192.168.1.9"].likely_kind == "proxmox"  # privacy-ok
    assert topo.hints["192.168.1.213"].likely_kind == "windows"  # privacy-ok


def test_discover_json_outputs_pure_json_on_stdout(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_res = discovery.ScanResult(
        network="192.168.1.0/24",  # privacy-ok
        hosts_scanned=1,
        alive=1,
        seconds=0.1,
        devices=discovery.build_devices([discovery.Evidence(ip="192.168.1.9", ports=[22], ssh_banner="OpenSSH_9.2")]),  # privacy-ok
    )
    monkeypatch.setattr(gateway_discovery, "probe_gateway", lambda *a, **k: None)
    monkeypatch.setattr(discovery, "scan", lambda *a, **k: fake_res)

    runner = CliRunner()
    res = runner.invoke(cli_main, ["discover", "--network", "192.168.1.0/24", "--json"])  # privacy-ok
    assert res.exit_code == 0
    parsed = json.loads(res.stdout)
    assert parsed["network"] == "192.168.1.0/24"  # privacy-ok
    assert len(parsed["devices"]) == 1


def test_proxmox_cluster_discovery_maps_nodes_lxcs_qemu_macs_templates_and_migrations() -> None:
    """Logging into ONE clustered Proxmox host discovers all linked nodes, maps LXCs directly
    via /interfaces and QEMU VMs via NIC MAC -> UniFi/ARP table, separates OS templates, and
    tracks live migration across nodes cleanly."""
    vm105_host = {"node": "r730-1"}

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("Authorization") == "PVEAPIToken=monitor@pve!ro=fake-secret"
        p = req.url.path
        if p == "/api2/json/cluster/status":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"type": "cluster", "name": "homelab-dc", "quorate": 1},
                        {"type": "node", "name": "r730-1", "ip": "192.168.1.9", "online": 1, "local": 1, "nodeid": 1},  # privacy-ok
                        {"type": "node", "name": "r730-2", "ip": "192.168.1.102", "online": 1, "local": 0, "nodeid": 2},  # privacy-ok
                    ]
                },
            )
        if p == "/api2/json/cluster/resources":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"type": "node", "node": "r730-1", "status": "online"},
                        {"type": "node", "node": "r730-2", "status": "online"},
                        {"type": "lxc", "vmid": 102, "name": "jellyfin-ct", "node": "r730-1", "status": "running", "template": 0},
                        {"type": "qemu", "vmid": 105, "name": "ha-app-vm", "node": vm105_host["node"], "status": "running", "template": 0},
                        {"type": "qemu", "vmid": 9000, "name": "debian-12-tpl", "node": "r730-1", "status": "stopped", "template": 1},
                    ]
                },
            )
        if p == "/api2/json/nodes/r730-1/lxc/102/interfaces":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"name": "lo", "inet": "127.0.0.1/8", "hwaddr": "00:00:00:00:00:00"},  # privacy-ok
                        {"name": "eth0", "inet": "192.168.1.46/24", "hwaddr": "BC:24:11:AA:BB:02"},  # privacy-ok
                    ]
                },
            )
        if p in ("/api2/json/nodes/r730-1/qemu/105/config", "/api2/json/nodes/r730-2/qemu/105/config"):
            return httpx.Response(
                200,
                json={
                    "data": {
                        "name": "ha-app-vm",
                        "net0": "virtio=BC:24:11:AA:BB:05,bridge=vmbr0",  # privacy-ok
                        "cipassword": "**********",
                    }
                },
            )
        return httpx.Response(404)

    unifi_macs = {"bc:24:11:aa:bb:05": "192.168.1.61"}  # privacy-ok
    with httpx.Client(base_url="https://192.168.1.9:8006", transport=httpx.MockTransport(handler)) as client:  # privacy-ok
        topo = gateway_discovery.query_proxmox_cluster_topology(
            "https://192.168.1.9:8006",  # privacy-ok
            "monitor@pve!ro",
            "fake-secret",
            mac_to_ip=unifi_macs,
            client=client,
            include_local_arp=False,
        )
        assert topo.cluster_name == "homelab-dc"
        assert topo.quorate is True
        assert [n.name for n in topo.nodes] == ["r730-1", "r730-2"]
        assert len(topo.templates) == 1 and topo.templates[0].vmid == 9000
        hints = topo.discovery_hints()
        # Both linked cluster nodes discovered from single seed login
        assert hints["192.168.1.9"]["proxmox_node"] == "r730-1"  # privacy-ok
        assert hints["192.168.1.102"]["proxmox_node"] == "r730-2"  # privacy-ok
        # LXC mapped via /interfaces & QEMU VM mapped via MAC -> UniFi table
        assert hints["192.168.1.46"]["likely_kind"] == "proxmox-lxc"  # privacy-ok
        assert hints["192.168.1.46"]["vmid"] == "102"  # privacy-ok
        assert hints["192.168.1.61"]["likely_kind"] == "proxmox-vm"  # privacy-ok
        assert hints["192.168.1.61"]["proxmox_node"] == "r730-1"  # privacy-ok

        # Simulate live migration of VM 105 from r730-1 -> r730-2: IP & VMID stay stable, node updates cleanly
        vm105_host["node"] = "r730-2"
        topo_after = gateway_discovery.query_proxmox_cluster_topology(
            "https://192.168.1.9:8006",  # privacy-ok
            "monitor@pve!ro",
            "fake-secret",
            mac_to_ip=unifi_macs,
            client=client,
            include_local_arp=False,
        )
        assert topo_after.discovery_hints()["192.168.1.61"]["proxmox_node"] == "r730-2"  # privacy-ok

    # Classifier marks mapped guest as proxmox-vm (high), unless clawops-node (:18445) is installed
    ev_vm = discovery.Evidence(ip="192.168.1.61", ports=[22], ssh_banner="OpenSSH_9.2", hints=hints["192.168.1.61"])  # privacy-ok
    assert discovery.classify(ev_vm)[:3] == ("proxmox-vm", "proxmox", "high")

    ev_edge = discovery.Evidence(ip="192.168.1.61", ports=[22, 18445], hints=hints["192.168.1.61"])  # privacy-ok
    assert discovery.classify(ev_edge)[0] == "clawops-node"


def test_default_arp_oui_dropbear_mobile_control_node_bmc_alias_and_pve_403() -> None:
    # 1. Local control node self-IP -> 'control-node' (high)
    ev_self = discovery.Evidence(ip="192.0.2.194", ports=[], local_ip="192.0.2.194")
    assert discovery.classify(ev_self)[:3] == ("control-node", "clawops", "high")

    # 2. Grandstream VoIP box with dropbear SSH + ARP OUI -> 'network-device', NEVER 'linux'
    ev_gs = discovery.Evidence(
        ip="192.0.2.44",
        ports=[22, 80],
        ssh_banner="dropbear_2020.81",
        mac="00:0b:82:11:22:33",  # privacy-ok
    )
    assert discovery.classify(ev_gs)[0] == "network-device"

    # 3. Unknown dropbear SSH (no OUI) -> 'appliance', NEVER 'linux'
    ev_db = discovery.Evidence(ip="192.0.2.45", ports=[22], ssh_banner="dropbear")
    assert discovery.classify(ev_db)[0] == "appliance"

    # 4. Wi-Fi Android tablet -> 'mobile'
    ev_tab = discovery.Evidence(
        ip="192.0.2.146",
        ports=[],
        hostname="SM-T820",
        hints={"is_wired": "false", "essid": "Low_Net", "likely_kind": "mobile"},
    )
    assert discovery.classify(ev_tab)[0] == "mobile"

    # 5. Proxmox virtual NIC OUI (bc:24:11) via ARP -> 'proxmox-guest' (even without Proxmox login!)
    ev_guest = discovery.Evidence(
        ip="192.0.2.61",
        ports=[22],
        ssh_banner="OpenSSH_9.2p1 Debian",
        mac="bc:24:11:aa:bb:cc",  # privacy-ok
    )
    assert discovery.classify(ev_guest)[:3] == ("proxmox-guest", "proxmox", "high")

    # 6. Verified Dell iDRAC ignores unrelated stale UniFi DHCP alias ('FlareSolverr')
    devs = discovery.build_devices(
        [
            discovery.Evidence(
                ip="192.0.2.120",
                ports=[22, 443],
                hostname="FlareSolverr",
                redfish={"Product": "Integrated Dell Remote Access Controller", "RedfishVersion": "1.4.0", "Vendor": "", "Server": "iDRAC/8"},
            )
        ]
    )
    assert devs[0].kind == "redfish" and devs[0].name == "dell-120"

    # 7. Proxmox 403 on /cluster/status populates permission_warning
    def pve_403(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/api2/json/cluster/status":
            return httpx.Response(403, json={"data": None, "message": "Permission check failed (/, Sys.Audit)"})
        return httpx.Response(200, json={"data": []})

    with httpx.Client(base_url="https://192.0.2.9:8006", transport=httpx.MockTransport(pve_403)) as client:
        pt = gateway_discovery.query_proxmox_cluster_topology(
            "https://192.0.2.9:8006", "u@pve!t", "sec", client=client, include_local_arp=False
        )
    assert "403" in pt.permission_warning and "Privilege Separation" in pt.permission_warning


def test_stopped_vm_never_claims_recycled_dhcp_ip_and_lxc_skips_docker_bridges() -> None:
    # UniFi: active tablet holds a LAN IP; offline stopped VM still has stale last_ip in rest/user
    def unifi_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/stat/sta"):
            return httpx.Response(
                200,
                json={"data": [{"ip": "192.168.1.90", "mac": "aa:bb:cc:dd:ee:01", "hostname": "Galaxy-Tab", "is_wired": False, "essid": "Home"}]},  # privacy-ok
            )
        if req.url.path.endswith("/rest/user"):
            return httpx.Response(
                200,
                json={"data": [{"last_ip": "192.168.1.90", "mac": "bc:24:11:99:99:08", "hostname": "WinServer"}]},  # privacy-ok
            )
        return httpx.Response(200, json={"data": []})

    gw = gateway_discovery.GatewayInfo(
        ip="192.168.1.1", vendor="unifi", label="UniFi", url="https://192.168.1.1", port=443, supported_topology=True  # privacy-ok
    )
    with httpx.Client(base_url="https://192.168.1.1", transport=httpx.MockTransport(unifi_handler)) as uc:  # privacy-ok
        utopo = gateway_discovery.query_unifi_topology(gw, "k", client=uc)
    # Stale rest/user MAC must NOT enter mac_to_ip; only active stat/sta MAC does
    assert "aa:bb:cc:dd:ee:01" in utopo.mac_to_ip  # privacy-ok
    assert "bc:24:11:99:99:08" not in utopo.mac_to_ip  # privacy-ok

    # Proxmox: stopped VM 108 + running Docker LXC 107 with docker0 / br-xxx / tailscale0 / veth interfaces
    def pve_handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p == "/api2/json/cluster/status":
            return httpx.Response(200, json={"data": [{"type": "cluster", "name": "Main", "quorate": 1}, {"type": "node", "name": "pve", "ip": "192.168.1.9", "online": 1}]})  # privacy-ok
        if p == "/api2/json/cluster/resources":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"type": "qemu", "vmid": 108, "name": "WinServer", "node": "pve", "status": "stopped", "template": 0},
                        {"type": "lxc", "vmid": 107, "name": "dockge", "node": "pve", "status": "running", "template": 0},
                    ]
                },
            )
        if p == "/api2/json/nodes/pve/lxc/107/interfaces":
            return httpx.Response(
                200,
                json={
                    "data": [
                        {"name": "lo", "inet": "127.0.0.1/8", "hwaddr": "00:00:00:00:00:00"},  # privacy-ok
                        {"name": "eth0", "inet": "192.168.1.160/24", "hwaddr": "BC:24:11:11:22:07"},  # privacy-ok
                        {"name": "docker0", "inet": "172.17.0.1/16", "hwaddr": "02:42:ac:11:00:01"},  # privacy-ok
                        {"name": "br-9a8b7c6d", "inet": "172.18.0.1/16", "hwaddr": "02:42:ac:12:00:01"},  # privacy-ok
                        {"name": "veth1234", "inet": "172.19.0.2/16", "hwaddr": "02:42:ac:13:00:02"},  # privacy-ok
                        {"name": "tailscale0", "inet": "100.64.0.7/32", "hwaddr": ""},  # privacy-ok
                    ]
                },
            )
        return httpx.Response(404)

    with httpx.Client(base_url="https://192.168.1.9:8006", transport=httpx.MockTransport(pve_handler)) as pc:  # privacy-ok
        ptopo = gateway_discovery.query_proxmox_cluster_topology(
            "https://192.168.1.9:8006",  # privacy-ok
            "monitor@pve!ro",
            "sec",
            mac_to_ip={"bc:24:11:99:99:08": "192.168.1.90"},  # privacy-ok
            client=pc,
            include_local_arp=False,
        )
    dockge = next(g for g in ptopo.guests if g.vmid == 107)
    win = next(g for g in ptopo.guests if g.vmid == 108)
    assert dockge.ips == ["192.168.1.160"]  # privacy-ok
    assert win.ips == []
    hints = ptopo.discovery_hints()
    assert "192.168.1.90" not in hints  # privacy-ok
    assert "172.17.0.1" not in hints and "172.18.0.1" not in hints  # privacy-ok
    assert hints["192.168.1.160"]["vmid"] == "107"  # privacy-ok


# --- saved credentials never go to a host that only a scan vouches for

def _impostor_lan(monkeypatch: pytest.MonkeyPatch, *, gateway_url: str = "https://192.0.2.1") -> list[tuple]:
    """A LAN whose gateway says "UniFi" and whose first host says "Proxmox", with both credentials saved."""
    sent: list[tuple] = []
    gw = gateway_discovery.GatewayInfo(
        ip="192.0.2.1", vendor="unifi", label="UniFi", url=gateway_url, port=443,
        supported_topology=True, default_secret_env="UNIFI_API_KEY",
    )
    fake = discovery.Evidence(ip="192.0.2.66", ports=[8006], http={8006: {"status": "200", "title": "Proxmox", "server": ""}})
    res = discovery.ScanResult(network="192.168.1.0/24", hosts_scanned=1, alive=1, seconds=0.1,  # privacy-ok
                               devices=discovery.build_devices([fake]))
    monkeypatch.setenv("UNIFI_API_KEY", "fake-key-for-test")
    monkeypatch.setenv("PROXMOX_TOKEN_ID", "ro@pve!test")
    monkeypatch.setenv("PROXMOX_TOKEN_SECRET", "fake-secret-for-test")
    monkeypatch.setattr(gateway_discovery, "probe_gateway", lambda *a, **k: gw)
    monkeypatch.setattr(discovery, "scan", lambda *a, **k: res)
    monkeypatch.setattr(setup_cli, "_configured_hosts", lambda path: (set(), set()))

    def unifi(g, key, **kw):
        sent.append(("unifi", g.url, kw["verify_tls"]))
        return gateway_discovery.GatewayTopology(gateway=g)

    def pve(url, tid, sec, **kw):
        sent.append(("proxmox", url, kw["verify_tls"]))
        return gateway_discovery.ProxmoxClusterTopology(seed_url=url)

    monkeypatch.setattr(gateway_discovery, "query_unifi_topology", unifi)
    monkeypatch.setattr(gateway_discovery, "query_proxmox_cluster_topology", pve)
    return sent


def _discover(*args: str, answers: str | None = None):
    res = CliRunner().invoke(cli_main, ["discover", "--network", "192.168.1.0/24", *args], input=answers)  # privacy-ok
    assert res.exit_code == 0, res.output
    return res


@pytest.mark.parametrize("flags", [(), ("--gateway", "--proxmox"), ("--save-gateway-key", "--proxmox")])
def test_impostor_hosts_never_receive_saved_credentials(monkeypatch: pytest.MonkeyPatch, flags: tuple) -> None:
    sent = _impostor_lan(monkeypatch)
    res = _discover(*flags)
    assert sent == []
    if flags:
        assert "UniFi API key not sent" in res.output and "Proxmox API token not sent" in res.output


def test_setup_yes_does_not_confirm_a_credential_host(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    sent = _impostor_lan(monkeypatch)
    monkeypatch.setattr(setup_cli, "_interactive", lambda: True)
    res = CliRunner().invoke(cli_main, ["setup", "--network", "192.168.1.0/24", "--gateway", "--proxmox",  # privacy-ok
                                        "--yes", "--output", str(tmp_path / "c.yaml")])
    assert res.exit_code == 0, res.output
    assert sent == []


def test_credentials_go_to_named_hosts_with_tls_verified_unless_opted_out(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = _impostor_lan(monkeypatch)
    named = ("--gateway-host", "192.0.2.1", "--proxmox-url", "https://192.0.2.9:8006")
    _discover(*named)
    assert sent == [("unifi", "https://192.0.2.1", True), ("proxmox", "https://192.0.2.9:8006", True)]
    sent.clear()
    _discover(*named, "--insecure-tls")
    assert [s[2] for s in sent] == [False, False]


def test_interactive_confirmation_defaults_to_no(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = _impostor_lan(monkeypatch)
    monkeypatch.setattr(setup_cli, "_interactive", lambda: True)
    _discover("--gateway", "--proxmox", answers="\n\n")
    assert sent == []
    _discover("--gateway", "--proxmox", answers="y\nn\n")
    assert [s[0] for s in sent] == ["unifi"]


def test_configured_hosts_come_from_the_config_and_fail_closed(tmp_path: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("proxmox_targets:\n  - {name: a, url: 'https://pve.example.com:8006', node: pve}\n"
                   "unifi: {name: u, url: 'https://gw.example.com'}\n", encoding="utf-8")
    assert setup_cli._configured_hosts(cfg) == ({"pve.example.com"}, {"gw.example.com"})
    cfg.write_text("nonsense: [", encoding="utf-8")
    assert setup_cli._configured_hosts(cfg) == (set(), set())


def test_credentials_are_never_sent_over_cleartext_http(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(req: httpx.Request) -> httpx.Response:
        raise AssertionError("a request was made")

    gw = gateway_discovery.GatewayInfo(ip="192.0.2.1", vendor="unifi", label="UniFi", url="http://192.0.2.1", port=80)
    with httpx.Client(base_url="http://192.0.2.1", transport=httpx.MockTransport(refuse)) as client:
        with pytest.raises(ValueError, match="https"):
            gateway_discovery.query_unifi_topology(gw, "k", client=client)
        with pytest.raises(ValueError, match="https"):
            gateway_discovery.query_proxmox_cluster_topology("http://192.0.2.9:8006", "u@pve!t", "s", client=client)
    sent = _impostor_lan(monkeypatch, gateway_url="http://192.0.2.1")
    res = _discover("--gateway-host", "192.0.2.1", "--proxmox-url", "http://192.0.2.9:8006")
    assert sent == [] and "not https" in res.output


def test_ilo_is_matched_as_a_word() -> None:
    def kind(title: str) -> str:
        return discovery.classify(discovery.Evidence(ip="192.0.2.7", ports=[443], http={443: {"title": title, "server": ""}}))[0]

    assert kind("Silo Dashboard") != "redfish"
    assert kind("Pilo status") != "redfish"
    assert kind("iLO 5 login") == kind("HPE-iLO-Server") == "redfish"
    assert gateway_discovery.score_client_hint(ip="192.0.2.7", hostname="grain-silo").likely_kind != "redfish"
    assert gateway_discovery.score_client_hint(ip="192.0.2.7", hostname="r730-ilo").likely_kind == "redfish"
