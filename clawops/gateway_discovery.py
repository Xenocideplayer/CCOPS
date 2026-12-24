"""Gateway-first network topology discovery and secure local credential storage.

Workflow (100% read-only):
1. Detect the local default gateway IP from the OS routing table (zero packets).
2. Peek the gateway's web UI (unauthenticated, no credentials) to identify manufacturer/OS
   (e.g. UniFi OS, OPNsense, pfSense, MikroTik, OpenWrt).
3. When the gateway supports read-only topology inspection (UniFi OS today) and the operator
   supplies a read-only API key (stored in ~/.config/clawops/secrets.env at mode 0600, never
   in YAML or git), query its read-only network/client/device endpoints to learn:
   - Local DNS domain & private VLAN subnets
   - Hostnames, MAC manufacturers (Dell/HPE/Supermicro/Ubiquiti/Proxmox), and probability hints
     so targeted device discovery immediately identifies BMCs (iDRAC/iLO), Proxmox hypervisors,
     and UniFi infrastructure without blind guessing.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from clawops.discovery import (
    ILO_RE,
    _PRIVATE_NETS,
    detect_default_gateway,
    http_peek,
    plain,
)
from clawops.usb_ups import (
    detect_proxmox_usb_ups_passthrough,
    parse_proxmox_hardware_usb,
)

DEFAULT_SECRETS_FILE = Path.home() / ".config" / "clawops" / "secrets.env"
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_SAFE_SITE_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


@dataclass
class GatewayInfo:
    """Unauthenticated fingerprint of the LAN's default gateway."""

    ip: str
    vendor: str  # unifi | opnsense | pfsense | mikrotik | openwrt | unknown
    label: str
    url: str
    port: int
    title: str = ""
    server: str = ""
    supported_topology: bool = False
    default_secret_env: str = ""


@dataclass
class TopologyHint:
    """Probability-scored device hint learned from the gateway's read-only inventory."""

    ip: str
    hostname: str = ""
    manufacturer: str = ""
    likely_kind: str = ""  # redfish | proxmox | proxmox-guest | unifi-device | network-device | camera | iot | mobile | nas | windows | linux | ""
    probability: float = 0.0
    vlan_name: str = ""
    is_wired: bool | None = None
    essid: str = ""
    summary: str = ""

    def to_discovery_hint(self) -> dict[str, str]:
        out: dict[str, str] = {}
        if self.hostname:
            out["hostname"] = plain(self.hostname, 60)
        if self.manufacturer:
            out["manufacturer"] = plain(self.manufacturer, 40)
        if self.likely_kind:
            out["likely_kind"] = self.likely_kind
        if self.is_wired is not None:
            out["is_wired"] = "true" if self.is_wired else "false"
        if self.essid:
            out["essid"] = plain(self.essid, 40)
        if self.summary:
            out["summary"] = plain(self.summary, 70)
        return out


@dataclass
class GatewayTopology:
    """Read-only LAN layout learned from a supported gateway (e.g. UniFi OS)."""

    gateway: GatewayInfo
    local_domain: str = ""
    subnets: list[str] = field(default_factory=list)
    hints: dict[str, TopologyHint] = field(default_factory=dict)
    mac_to_ip: dict[str, str] = field(default_factory=dict)
    infra_count: int = 0
    client_count: int = 0

    def discovery_hints(self) -> dict[str, dict[str, str]]:
        return {ip: hint.to_discovery_hint() for ip, hint in self.hints.items()}


@dataclass
class ProxmoxClusterNode:
    """One Proxmox VE node belonging to a standalone host or clustered datacenter."""

    name: str
    ip: str = ""
    online: bool = False
    local: bool = False
    node_id: int = 0


@dataclass
class ProxmoxGuest:
    """One QEMU VM or LXC container discovered via the Proxmox cluster API."""

    vmid: int
    guest_type: str  # qemu | lxc
    name: str
    node: str  # current host node (tracks live migration / HA failover)
    status: str = "unknown"
    is_template: bool = False
    cluster_name: str = ""
    macs: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass
class ProxmoxClusterTopology:
    """Entire clustered (or standalone) Proxmox datacenter discovered from a single read-only login."""

    seed_url: str
    cluster_name: str = ""
    quorate: bool | None = None
    standalone: bool = False  # status answered with one node and no cluster entry: quorum does not apply
    nodes: list[ProxmoxClusterNode] = field(default_factory=list)
    guests: list[ProxmoxGuest] = field(default_factory=list)
    templates: list[ProxmoxGuest] = field(default_factory=list)
    usb_ups_devices: list[dict[str, str]] = field(default_factory=list)
    permission_warning: str = ""

    def discovery_hints(self) -> dict[str, dict[str, str]]:
        """Produce IP-keyed discovery hints for every linked cluster node and every mapped VM/LXC."""
        out: dict[str, dict[str, str]] = {}
        cluster_label = f"cluster={self.cluster_name}" if self.cluster_name else "standalone"
        for node in self.nodes:
            if not node.ip:
                continue
            out[node.ip] = {
                "hostname": plain(node.name, 60),
                "proxmox_node": plain(node.name, 60),
                "proxmox_cluster": plain(self.cluster_name, 40),
                "likely_kind": "proxmox",
                "summary": plain(f"Proxmox node {node.name} ({cluster_label})", 70),
            }
        for guest in self.guests:
            # Never let a stopped VM/LXC claim an active LAN IP (e.g. recycled DHCP lease).
            if guest.status != "running":
                continue
            kind = "proxmox-lxc" if guest.guest_type == "lxc" else "proxmox-vm"
            prefix = "CT" if guest.guest_type == "lxc" else "VM"
            summary = f"Proxmox {prefix} {guest.vmid} ({guest.name}) on {guest.node}"
            if self.cluster_name:
                summary += f" [{self.cluster_name}]"
            for ip in guest.ips:
                if ip in out and out[ip].get("likely_kind") == "proxmox":
                    continue
                out[ip] = {
                    "hostname": plain(guest.name, 60),
                    "proxmox_node": plain(guest.node, 60),
                    "proxmox_cluster": plain(self.cluster_name, 40),
                    "vmid": str(guest.vmid),
                    "guest_type": guest.guest_type,
                    "likely_kind": kind,
                    "summary": plain(summary, 70),
                }
        return out


# ----------------------------------------------------------------------------- secure secret storage

def save_secret(var_name: str, secret_value: str, path: Path = DEFAULT_SECRETS_FILE) -> Path:
    """Persist a single KEY=VALUE secret into ~/.config/clawops/secrets.env (chmod 600, atomic)."""
    key = var_name.strip()
    if not _ENV_KEY_RE.match(key):
        raise ValueError(f"Invalid environment variable name: {var_name!r}")
    val = secret_value.strip()
    if not val or any(ord(ch) < 32 for ch in val):
        raise ValueError("Secret value must be non-empty and contain no control characters.")

    existing: dict[str, str] = {}
    if path.exists():
        existing = load_secrets(path)
    existing[key] = val

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass

    lines = [
        "# ClawCenterOPS local credentials (chmod 600 — NEVER commit or share).",
        *(f"{k}={v}" for k, v in sorted(existing.items())),
        "",
    ]
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, "\n".join(lines).encode("utf-8"))
    finally:
        os.close(fd)
    os.replace(tmp, path)
    return path


def load_secrets(path: Path = DEFAULT_SECRETS_FILE) -> dict[str, str]:
    """Read KEY=VALUE pairs from ~/.config/clawops/secrets.env without raising on missing file."""
    if not path.exists():
        return {}
    out: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return {}
    for line in text.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#") or "=" not in clean:
            continue
        k, v = clean.split("=", 1)
        k = k.strip()
        if _ENV_KEY_RE.match(k):
            out[k] = v.strip()
    return out


def resolve_secret(var_name: str, path: Path = DEFAULT_SECRETS_FILE) -> str:
    """Resolve secret from process environment first, falling back to ~/.config/clawops/secrets.env."""
    env_val = os.environ.get(var_name, "").strip()
    if env_val:
        return env_val
    return load_secrets(path).get(var_name, "").strip()


# ----------------------------------------------------------------------------- gateway probe

def probe_gateway(gateway_ip: str | None = None, timeout: float = 3.0) -> GatewayInfo | None:
    """Detect and fingerprint the LAN default gateway without credentials."""
    ip = (gateway_ip or detect_default_gateway() or "").strip()
    if not ip:
        return None
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    if not any(addr in net for net in _PRIVATE_NETS):
        return None

    best_port = 443
    best_info: dict[str, str] = {}
    for port in (443, 8443, 80):
        info, _ = http_peek(ip, port, timeout=timeout, path="/")
        if info:
            best_port, best_info = port, info
            if info.get("title") or info.get("server"):
                break

    title = best_info.get("title", "")
    server = best_info.get("server", "")
    blob = f"{title} {server}".lower()
    scheme = "https" if best_port in (443, 8443) else "http"
    url = f"{scheme}://{ip}" if best_port in (80, 443) else f"{scheme}://{ip}:{best_port}"

    if "unifi" in blob or "ubiquiti" in blob:
        return GatewayInfo(
            ip=ip,
            vendor="unifi",
            label="UniFi OS Gateway / Controller",
            url=url,
            port=best_port,
            title=title,
            server=server,
            supported_topology=True,
            default_secret_env="UNIFI_API_KEY",
        )
    for needle, vendor, label in (
        ("opnsense", "opnsense", "OPNsense Firewall"),
        ("pfsense", "pfsense", "pfSense Firewall"),
        ("mikrotik", "mikrotik", "MikroTik RouterOS"),
        ("routeros", "mikrotik", "MikroTik RouterOS"),
        ("openwrt", "openwrt", "OpenWrt Router"),
    ):
        if needle in blob:
            return GatewayInfo(
                ip=ip,
                vendor=vendor,
                label=label,
                url=url,
                port=best_port,
                title=title,
                server=server,
                supported_topology=False,
            )

    return GatewayInfo(
        ip=ip,
        vendor="unknown",
        label="LAN Gateway",
        url=url,
        port=best_port,
        title=title,
        server=server,
        supported_topology=False,
    )


# ----------------------------------------------------------------------------- UniFi topology hints

def score_client_hint(
    *,
    ip: str,
    hostname: str = "",
    manufacturer: str = "",
    os_hint: str = "",
    vlan_name: str = "",
    is_unifi_infra: bool = False,
    is_wired: bool | None = None,
    essid: str = "",
) -> TopologyHint:
    """Deterministically score a client/device entry from gateway inventory into a discovery hint."""
    clean_host = plain(hostname, 60)
    clean_mfg = plain(manufacturer, 40)
    clean_os = plain(os_hint, 40)
    clean_vlan = plain(vlan_name, 32)
    clean_essid = plain(essid, 40)
    mfg_low = clean_mfg.lower()
    host_low = clean_host.lower()
    blob = f"{host_low} {mfg_low} {clean_os.lower()}"

    if is_unifi_infra or "ubiquiti" in mfg_low:
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg or "Ubiquiti",
            likely_kind="unifi-device",
            probability=0.95,
            vlan_name=clean_vlan,
            is_wired=is_wired,
            essid=clean_essid,
            summary=f"UniFi device ({clean_host or 'infra'})",
        )

    if ILO_RE.search(blob) or any(k in blob for k in ("idrac", "ipmi", "bmc", "ipmikvm", "openbmc")):
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg,
            likely_kind="redfish",
            probability=0.92,
            vlan_name=clean_vlan,
            is_wired=is_wired,
            summary=f"likely BMC ({clean_host or clean_mfg})",
        )

    # IMPORTANT: Proxmox Server Solutions GmbH OUI (bc:24:11) belongs to VM/LXC virtual NICs,
    # whereas physical Proxmox hypervisors use their server vendor OUI (Dell/HPE/Supermicro/etc.).
    if "proxmox server solutions" in mfg_low:
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg,
            likely_kind="proxmox-guest",
            probability=0.90,
            vlan_name=clean_vlan,
            is_wired=is_wired,
            summary=f"Proxmox VM/LXC ({clean_host or ip})",
        )

    if any(k in f"{host_low} {clean_os.lower()}" for k in ("proxmox", "pve")):
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg,
            likely_kind="proxmox",
            probability=0.92,
            vlan_name=clean_vlan,
            is_wired=is_wired,
            summary=f"likely Proxmox host ({clean_host or clean_mfg})",
        )

    if any(k in mfg_low for k in ("grandstream", "yealink", "polycom", "cisco", "mikrotik", "netgear", "tp-link")):
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg,
            likely_kind="network-device",
            probability=0.88,
            vlan_name=clean_vlan,
            is_wired=is_wired,
            summary=f"network/VoIP appliance ({clean_mfg})",
        )

    if any(k in mfg_low for k in ("reolink", "hikvision", "dahua", "amcrest", "axis communications")) or any(
        k in host_low for k in ("nvr", "ipctv", "ipc-", "camera")
    ):
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg,
            likely_kind="camera",
            probability=0.88,
            vlan_name=clean_vlan,
            is_wired=is_wired,
            essid=clean_essid,
            summary=f"camera/NVR ({clean_host or clean_mfg})",
        )

    if is_wired is False and (
        any(k in blob for k in ("galaxy", "sm-", "tablet", "iphone", "ipad", "pixel", "android", "qualcomm", "apple", "samsung"))
        or bool(clean_essid)
    ):
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg,
            likely_kind="mobile",
            probability=0.85,
            vlan_name=clean_vlan,
            is_wired=False,
            essid=clean_essid,
            summary=f"Wi-Fi client ({clean_host or clean_mfg} on {clean_essid or 'Wi-Fi'})",
        )

    if any(k in blob for k in ("solax", "high-flying", "espressif", "tuya", "shelly", "anker", "shenzhen bilian")):
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg,
            likely_kind="iot",
            probability=0.80,
            vlan_name=clean_vlan,
            is_wired=is_wired,
            essid=clean_essid,
            summary=f"IoT/smart device ({clean_host or clean_mfg})",
        )

    if any(k in mfg_low for k in ("dell", "hewlett", "hpe", "supermicro")):
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg,
            likely_kind="redfish",
            probability=0.75,
            vlan_name=clean_vlan,
            is_wired=is_wired,
            summary=f"server vendor {clean_mfg} ({clean_host or ip})",
        )

    if any(k in blob for k in ("synology", "truenas", "qnap", "unraid")):
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg,
            likely_kind="nas",
            probability=0.85,
            vlan_name=clean_vlan,
            is_wired=is_wired,
            summary=f"likely NAS ({clean_host or clean_mfg})",
        )

    if "windows" in blob or "microsoft" in mfg_low:
        return TopologyHint(
            ip=ip,
            hostname=clean_host,
            manufacturer=clean_mfg,
            likely_kind="windows",
            probability=0.70,
            vlan_name=clean_vlan,
            is_wired=is_wired,
            summary=f"Windows host ({clean_host or clean_mfg})",
        )

    summary_parts = [p for p in (clean_host, clean_mfg, clean_vlan) if p]
    return TopologyHint(
        ip=ip,
        hostname=clean_host,
        manufacturer=clean_mfg,
        likely_kind="",
        probability=0.3,
        vlan_name=clean_vlan,
        is_wired=is_wired,
        essid=clean_essid,
        summary=" · ".join(summary_parts),
    )


def query_unifi_topology(
    gateway: GatewayInfo,
    api_key: str,
    *,
    site: str = "default",
    verify_tls: bool = True,
    client: httpx.Client | None = None,
) -> GatewayTopology:
    """Query strictly read-only UniFi OS inventory endpoints to learn local domain, VLANs, and client hints."""
    clean_site = site.strip() or "default"
    if not _SAFE_SITE_RE.match(clean_site) or ".." in clean_site:
        raise ValueError(f"Invalid UniFi site name: {site!r}")

    if not gateway.url.lower().startswith("https://"):
        raise ValueError("The UniFi API key is only sent over https")
    topo = GatewayTopology(gateway=gateway)
    hdrs = {"X-API-KEY": api_key}
    owns_client = client is None
    http = client or httpx.Client(
        base_url=gateway.url.rstrip("/"),
        verify=verify_tls,
        headers=hdrs,
        timeout=8.0,
        follow_redirects=False,
        trust_env=False,
    )
    try:
        # 1. Local domain & private VLAN subnets
        r_net = http.get(f"/proxy/network/api/s/{clean_site}/rest/networkconf", headers=hdrs)
        if r_net.status_code == 200:
            for item in (r_net.json().get("data", []) if isinstance(r_net.json(), dict) else []):
                if not isinstance(item, dict):
                    continue
                dom = plain(item.get("domain_name", ""), 64)
                if dom and not topo.local_domain:
                    topo.local_domain = dom
                raw_sub = str(item.get("ip_subnet", "")).strip()
                if raw_sub:
                    try:
                        net = ipaddress.IPv4Network(raw_sub, strict=False)
                        if any(net.subnet_of(p) for p in _PRIVATE_NETS) and net.num_addresses <= 1024:
                            cidr = str(net)
                            if cidr not in topo.subnets:
                                topo.subnets.append(cidr)
                    except ValueError:
                        pass

        # 2. UniFi infrastructure devices (UDM, switches, APs)
        r_dev = http.get(f"/proxy/network/api/s/{clean_site}/stat/device", headers=hdrs)
        if r_dev.status_code == 200:
            for item in (r_dev.json().get("data", []) if isinstance(r_dev.json(), dict) else []):
                if not isinstance(item, dict):
                    continue
                ip = str(item.get("ip", "")).strip()
                if not ip:
                    continue
                mac = _normalize_mac(str(item.get("mac", "")))
                if mac:
                    topo.mac_to_ip[mac] = ip
                name = str(item.get("name") or item.get("model") or "")
                is_gw = ip == gateway.ip or str(item.get("type", "")).lower() in ("udm", "ugw", "uxg")
                hint = score_client_hint(
                    ip=ip,
                    hostname=name,
                    manufacturer="Ubiquiti",
                    is_unifi_infra=not is_gw,
                )
                if is_gw:
                    hint.likely_kind = "unifi"
                    hint.probability = 1.0
                    hint.summary = f"UniFi gateway ({plain(name, 40) or 'controller'})"
                topo.hints[ip] = hint
                topo.infra_count += 1

        # 3. Active & known clients (DHCP/static IP, hostname, OUI manufacturer, OS fingerprint)
        #    Only active clients (stat/sta) populate mac_to_ip so stale offline DHCP leases
        #    in rest/user never collide with recycled IPs on currently online devices.
        for endpoint, is_active in (
            (f"/proxy/network/api/s/{clean_site}/stat/sta", True),
            (f"/proxy/network/api/s/{clean_site}/rest/user", False),
        ):
            r_cli = http.get(endpoint, headers=hdrs)
            if r_cli.status_code != 200:
                continue
            body = r_cli.json()
            for item in (body.get("data", []) if isinstance(body, dict) else []):
                if not isinstance(item, dict):
                    continue
                ip = str(item.get("ip") or item.get("fixed_ip") or item.get("last_ip") or "").strip()
                if not ip:
                    continue
                try:
                    addr = ipaddress.IPv4Address(ip)
                    if not any(addr in p for p in _PRIVATE_NETS):
                        continue
                except ValueError:
                    continue
                mac = _normalize_mac(str(item.get("mac", "")))
                if is_active and mac and mac not in topo.mac_to_ip:
                    topo.mac_to_ip[mac] = ip
                if ip in topo.hints:
                    continue
                host = str(item.get("name") or item.get("hostname") or "")
                mfg = str(item.get("oui") or item.get("manufacturer") or "")
                raw_os = item.get("os_name")
                os_name = raw_os if isinstance(raw_os, str) else ""
                vlan = str(item.get("network") or "")
                wired_raw = item.get("is_wired")
                is_wired = bool(wired_raw) if wired_raw is not None else None
                essid = str(item.get("essid") or "")
                topo.hints[ip] = score_client_hint(
                    ip=ip,
                    hostname=host,
                    manufacturer=mfg,
                    os_hint=os_name,
                    vlan_name=vlan,
                    is_wired=is_wired,
                    essid=essid,
                )
                topo.client_count += 1
        return topo
    finally:
        if owns_client:
            http.close()


# ----------------------------------------------------------------------------- Proxmox cluster & VM/LXC topology

_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
_SAFE_PVE_NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VIRTUAL_IFACE_PREFIXES = (
    "lo", "docker", "br-", "veth", "cni", "flannel", "cali",
    "virbr", "podman", "wg", "tun", "tap", "tailscale", "zt", "kube", "cilium",
)


def _is_virtual_guest_iface(name: str) -> bool:
    low = (name or "").strip().lower()
    if not low or low == "lo":
        return True
    return any(low.startswith(prefix) for prefix in _VIRTUAL_IFACE_PREFIXES)


def _normalize_mac(raw: str) -> str:
    m = _MAC_RE.search(raw or "")
    if not m:
        return ""
    norm = m.group(0).replace("-", ":").lower()
    return "" if norm == "00:00:00:00:00:00" else norm  # privacy-ok


def read_local_arp_mac_to_ip(arp_path: Path = Path("/proc/net/arp")) -> dict[str, str]:
    """Read local Linux ARP table for MAC -> private IPv4 mappings (zero packets, stdlib only)."""
    if not arp_path.exists():
        return {}
    out: dict[str, str] = {}
    try:
        text = arp_path.read_text(encoding="utf-8")
    except OSError:
        return {}
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip_str, mac_raw = parts[0].strip(), parts[3].strip()
        mac = _normalize_mac(mac_raw)
        if not mac:
            continue
        try:
            addr = ipaddress.IPv4Address(ip_str)
            if any(addr in net for net in _PRIVATE_NETS):
                out[mac] = ip_str
        except ValueError:
            continue
    return out


def parse_proxmox_net_macs(config_dict: dict[str, Any]) -> list[str]:
    """Extract ONLY NIC MAC addresses from a Proxmox QEMU/LXC config dict (discards all other fields)."""
    macs: list[str] = []
    for key, val in config_dict.items():
        if not isinstance(key, str) or not re.fullmatch(r"net\d{1,2}", key):
            continue
        mac = _normalize_mac(str(val))
        if mac and mac not in macs:
            macs.append(mac)
    return macs


_TEST_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
_IPV6_ULA_NET = ipaddress.ip_network("fc00::/7")  # privacy-ok
_NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}$", re.I)
_HOSTNAME_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_LOCAL_HOST_SUFFIXES = (".local", ".localdomain", ".lan", ".home.arpa", ".ts.net", ".internal")
_FORBIDDEN_PROXMOX_HOSTS = frozenset(
    {"localhost", "localhost.localdomain", "metadata.google.internal", "instance-data"}
)


def validate_proxmox_host(host: str) -> str:
    """Validate that a Proxmox host is a private LAN/tailnet IP or local hostname (prevents SSRF/token exfil)."""
    clean = host.strip().rstrip(".").lower()
    if not clean or clean in _FORBIDDEN_PROXMOX_HOSTS or clean.endswith(".localhost"):
        raise ValueError("Proxmox host must be a private LAN/tailnet address or local hostname.")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        if _NUMERIC_HOST_RE.match(clean) or not _HOSTNAME_LABEL_RE.match(clean):
            raise ValueError("Proxmox host must be a private LAN/tailnet address or local hostname.") from None
        if "." not in clean or clean.endswith(_LOCAL_HOST_SUFFIXES):
            return host.strip()
        raise ValueError(
            "Proxmox host must be a private LAN/tailnet IP or local hostname (.lan, .local, .localdomain, .ts.net, .home.arpa, .internal)."
        ) from None
    if isinstance(addr, ipaddress.IPv4Address):
        if any(addr in net for net in _PRIVATE_NETS) or any(addr in net for net in _TEST_NETS):
            return str(addr)
        raise ValueError("Proxmox host IP must be in a private LAN or tailnet range.")
    if addr in _IPV6_ULA_NET:
        return str(addr)
    raise ValueError("Proxmox host IPv6 address must be in a private ULA range.")


def _is_private_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str.split("/", 1)[0].strip())
        return any(addr in net for net in _PRIVATE_NETS)
    except ValueError:
        return False


def query_proxmox_cluster_topology(
    url: str,
    token_id: str,
    token_secret: str,
    *,
    mac_to_ip: dict[str, str] | None = None,
    verify_tls: bool = True,
    client: httpx.Client | None = None,
    include_local_arp: bool = True,
) -> ProxmoxClusterTopology:
    """Connect read-only to ONE Proxmox VE host to discover the entire cluster, nodes, VMs, LXCs, and templates.

    - Tracks each guest by (cluster, vmid, current_node) so live migrations and HA/shadow failovers
      update the host node cleanly without creating duplicate targets.
    - Resolves LXC IPs directly from GET /nodes/{node}/lxc/{vmid}/interfaces.
    - Resolves QEMU VM IPs by matching NIC MACs from GET /nodes/{node}/qemu/{vmid}/config against
      UniFi's MAC->IP table + local /proc/net/arp (zero QEMU Guest Agent / agent/file-read needed).
    """
    from urllib.parse import urlsplit

    if not url.lower().startswith("https://"):
        raise ValueError("The Proxmox API token is only sent over https")
    if client is None:
        parts = urlsplit(url.strip())
        if not parts.hostname:
            raise ValueError("Proxmox URL is missing a hostname")
        validate_proxmox_host(parts.hostname)
    topo = ProxmoxClusterTopology(seed_url=url.rstrip("/"))
    merged_macs: dict[str, str] = {}
    if include_local_arp:
        merged_macs.update(read_local_arp_mac_to_ip())
    for k, v in (mac_to_ip or {}).items():
        nk = _normalize_mac(k)
        if nk and _is_private_ipv4(v):
            merged_macs[nk] = v.split("/", 1)[0].strip()

    hdrs = {"Authorization": f"PVEAPIToken={token_id.strip()}={token_secret.strip()}"}
    owns_client = client is None
    http = client or httpx.Client(
        base_url=topo.seed_url,
        verify=verify_tls,
        headers=hdrs,
        timeout=8.0,
        follow_redirects=False,
        trust_env=False,
    )
    try:
        # 1. Cluster status: cluster name, quorum, and EVERY linked member node (+ corosync/LAN IP)
        r_status = http.get("/api2/json/cluster/status", headers=hdrs)
        nodes_by_name: dict[str, ProxmoxClusterNode] = {}
        if r_status.status_code in (401, 403):
            topo.permission_warning = (
                f"Proxmox API token returned HTTP {r_status.status_code} on /cluster/status (Sys.Audit). "
                "Uncheck 'Privilege Separation' on the API token or add a PVEAuditor API Token Permission on '/'."
            )
        elif r_status.status_code == 200:
            body = r_status.json()
            for item in (body.get("data", []) if isinstance(body, dict) else []):
                if not isinstance(item, dict):
                    continue
                itype = str(item.get("type", "")).lower()
                if itype == "cluster":
                    topo.cluster_name = plain(item.get("name", ""), 48)
                    if item.get("quorate") is not None:
                        topo.quorate = bool(item.get("quorate"))
                elif itype == "node":
                    nname = plain(item.get("name", ""), 64)
                    if not nname or not _SAFE_PVE_NODE_RE.match(nname):
                        continue
                    ip_raw = str(item.get("ip", "")).strip()
                    node_obj = ProxmoxClusterNode(
                        name=nname,
                        ip=ip_raw if _is_private_ipv4(ip_raw) else "",
                        online=bool(item.get("online", 0)),
                        local=bool(item.get("local", 0)),
                        node_id=int(item.get("nodeid") or 0),
                    )
                    nodes_by_name[nname] = node_obj
            items = body.get("data", []) if isinstance(body, dict) else []
            topo.standalone = [str(i.get("type", "")).lower() for i in items if isinstance(i, dict)] == ["node"]

        # 2. Cluster resources: ALL nodes, QEMU VMs, LXCs, and OS templates across the datacenter
        r_res = http.get("/api2/json/cluster/resources", headers=hdrs)
        if r_res.status_code == 200:
            body = r_res.json()
            for item in (body.get("data", []) if isinstance(body, dict) else []):
                if not isinstance(item, dict):
                    continue
                rtype = str(item.get("type", "")).lower()
                nname = plain(item.get("node", ""), 64)
                if rtype == "node" and nname and _SAFE_PVE_NODE_RE.match(nname):
                    if nname not in nodes_by_name:
                        nodes_by_name[nname] = ProxmoxClusterNode(
                            name=nname,
                            online=str(item.get("status", "")).lower() == "online",
                        )
                    continue
                if rtype not in ("qemu", "lxc"):
                    continue
                if not nname or not _SAFE_PVE_NODE_RE.match(nname):
                    continue
                try:
                    vmid = int(item["vmid"])
                except (KeyError, TypeError, ValueError):
                    continue
                gname = plain(item.get("name") or f"{rtype}-{vmid}", 60)
                is_tpl = bool(item.get("template", 0))
                raw_tags = str(item.get("tags") or "")
                tags = [plain(t, 24) for t in re.split(r"[;,\s]+", raw_tags) if t.strip()][:8]
                guest = ProxmoxGuest(
                    vmid=vmid,
                    guest_type=rtype,
                    name=gname,
                    node=nname,
                    status=plain(item.get("status", "unknown"), 20).lower(),
                    is_template=is_tpl,
                    cluster_name=topo.cluster_name,
                    tags=tags,
                )
                if is_tpl:
                    topo.templates.append(guest)
                else:
                    topo.guests.append(guest)

        topo.nodes = sorted(nodes_by_name.values(), key=lambda n: n.name)

        # 3. Resolve guest MACs & private LAN IPs (strictly GET-only, zero /agent/* calls!)
        for guest in topo.guests:
            if guest.status != "running":
                continue
            if guest.guest_type == "lxc":
                r_if = http.get(
                    f"/api2/json/nodes/{guest.node}/lxc/{guest.vmid}/interfaces",
                    headers=hdrs,
                )
                if r_if.status_code == 200:
                    body = r_if.json()
                    for iface in (body.get("data", []) if isinstance(body, dict) else []):
                        if not isinstance(iface, dict):
                            continue
                        if _is_virtual_guest_iface(str(iface.get("name", ""))):
                            continue
                        mac = _normalize_mac(str(iface.get("hwaddr", "")))
                        if mac and mac not in guest.macs:
                            guest.macs.append(mac)
                        inet = str(iface.get("inet", "")).split("/", 1)[0].strip()
                        if inet and _is_private_ipv4(inet) and inet not in guest.ips:
                            guest.ips.append(inet)
            elif guest.guest_type == "qemu":
                r_cfg = http.get(
                    f"/api2/json/nodes/{guest.node}/qemu/{guest.vmid}/config",
                    headers=hdrs,
                )
                if r_cfg.status_code == 200:
                    body = r_cfg.json()
                    cfg_data = body.get("data") if isinstance(body, dict) else None
                    if isinstance(cfg_data, dict):
                        guest.macs = parse_proxmox_net_macs(cfg_data)
                        for ups in detect_proxmox_usb_ups_passthrough(
                            guest.node, cfg_data, vmid=guest.vmid, guest_name=guest.name
                        ):
                            topo.usb_ups_devices.append(ups.to_public_dict())

            # Join any discovered NIC MACs against active UniFi + local ARP table
            for mac in guest.macs:
                mapped_ip = merged_macs.get(mac)
                if mapped_ip and mapped_ip not in guest.ips:
                    guest.ips.append(mapped_ip)

        # 4. Opportunistic read-only USB UPS hardware check per online node
        #    (silently skipped on 403 because Proxmox maps /hardware/usb to Sys.Modify)
        for node in topo.nodes:
            if not node.online:
                continue
            r_usb = http.get(f"/api2/json/nodes/{node.name}/hardware/usb", headers=hdrs)
            if r_usb.status_code == 200:
                body = r_usb.json()
                items = body.get("data", []) if isinstance(body, dict) else []
                if isinstance(items, list):
                    for ups in parse_proxmox_hardware_usb(node.name, items):
                        topo.usb_ups_devices.append(ups.to_public_dict())

        return topo
    finally:
        if owns_client:
            http.close()
