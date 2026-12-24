"""Find devices on a home or lab network and turn them into monitoring targets.

Read-only and opt-in. A scan does exactly this and nothing else:

* TCP connects to a short, fixed list of ports on each address in a private range.
* One UDP RMCP presence ping (port 623) to hosts that answered, to spot IPMI BMCs.
* For hosts that answered: the SSH banner, a plain unauthenticated HTTP(S) GET of the
  front page (title and Server header only) and of the Redfish service root.

It never logs in, never sends credentials and never changes anything. Public address
ranges are refused. Results stay in memory; nothing is written unless the operator asks
for a config file. Everything read from a device is untrusted text: it is length-bounded,
stripped of control characters and only ever used for matching or display.
"""

from __future__ import annotations

import ipaddress
import json
import hashlib
import re
import socket
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx
import yaml

from clawops.config import ClawOpsConfig
from clawops.osinfo.textsafe import clean_text

PORTS = (22, 80, 443, 445, 631, 3493, 5000, 5001, 8006, 8080, 8123, 8443, 9090, 9100, 11434, 18445)
WEB_PORTS = (80, 443, 5000, 5001, 8006, 8080, 8123, 8443, 9090)
TLS_PORTS = {443, 5001, 8006, 8443}
MAX_PREFIX_HOSTS = 1024
SCAN_DEADLINE_S = 90.0
MAX_BODY = 65536

_PRIVATE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))  # privacy-ok
_LOOPBACK = ipaddress.ip_network("127.0.0.0/8")
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
PEEK_DEADLINE_S = 6.0
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_SLUG = re.compile(r"[^a-z0-9]+")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# What each kind is monitored as, who needs which credentials, and a one-line hint.
KIND_LABELS = {
    "control-node": "This machine (ClawOps control node)",
    "proxmox": "Proxmox VE host",
    "proxmox-vm": "Proxmox VM",
    "proxmox-lxc": "Proxmox LXC container",
    "proxmox-guest": "Proxmox VM / LXC guest",
    "redfish": "Server management controller (Redfish)",
    "ipmi": "Server management controller (IPMI)",
    "unifi": "UniFi controller or gateway",
    "unifi-device": "UniFi access point / switch / camera",
    "clawops-node": "ClawOps node agent",
    "ups": "UPS (NUT server)",
    "ollama": "Ollama model server",
    "nas": "Network storage",
    "router": "Router or firewall",
    "home-assistant": "Home Assistant",
    "dns": "DNS or ad-blocking appliance",
    "linux": "Linux or Unix host (SSH)",
    "windows": "Windows host (SSH)",
    "network-device": "Network / VoIP appliance",
    "appliance": "Embedded appliance (dropbear SSH)",
    "camera": "Security camera / NVR",
    "iot": "IoT / smart device",
    "mobile": "Mobile / Wi-Fi client",
    "printer": "Printer",
    "web": "Device with a web page",
    "unknown": "Unidentified device",
}
CONFIDENCE_RANK = {"high": 2, "medium": 1, "low": 0}

# Public IEEE OUI prefixes (first 3 octets) used as a zero-packet fallback via /proc/net/arp
# when no gateway inventory is connected.
_OUI_HINTS: dict[str, tuple[str, str]] = {
    "bc:24:11": ("Proxmox", "proxmox-guest"),
    "52:54:00": ("QEMU/KVM", "linux"),
    "b8:27:eb": ("Raspberry Pi", "linux"),
    "dc:a6:32": ("Raspberry Pi", "linux"),
    "e4:5f:01": ("Raspberry Pi", "linux"),
    "2c:cf:67": ("Raspberry Pi", "linux"),
    "d8:3a:dd": ("Raspberry Pi", "linux"),
    "00:11:32": ("Synology", "nas"),
    "90:09:d0": ("Synology", "nas"),
    "00:08:9b": ("QNAP", "nas"),
    "24:5e:be": ("QNAP", "nas"),
    "ec:71:db": ("Reolink", "camera"),
    "9c:8e:cd": ("Reolink", "camera"),
    "c0:56:e3": ("Hikvision", "camera"),
    "4c:bd:8f": ("Hikvision", "camera"),
    "28:57:be": ("Hikvision", "camera"),
    "54:c4:15": ("Hikvision", "camera"),
    "bc:ad:28": ("Hikvision", "camera"),
    "00:0b:82": ("Grandstream", "network-device"),
    "c0:74:ad": ("Grandstream", "network-device"),
    "74:83:c2": ("Ubiquiti", "unifi-device"),
    "78:8a:20": ("Ubiquiti", "unifi-device"),
    "fc:ec:da": ("Ubiquiti", "unifi-device"),
    "e0:63:da": ("Ubiquiti", "unifi-device"),
    "b4:fb:e4": ("Ubiquiti", "unifi-device"),
    "f0:9f:c2": ("Ubiquiti", "unifi-device"),
    "24:5a:4c": ("Ubiquiti", "unifi-device"),
    "68:d7:9a": ("Ubiquiti", "unifi-device"),
    "d0:21:f9": ("Ubiquiti", "unifi-device"),
    "ac:8b:a9": ("Ubiquiti", "unifi-device"),
    "28:70:4e": ("Ubiquiti", "unifi-device"),
}
_MOBILE_NAME_RE = re.compile(r"(?i)\b(?:galaxy|iphone|ipad|pixel|android|oneplus|redmi|xiaomi|tablet)\b|^sm-[a-z0-9]")


def plain(text: Any, limit: int = 80) -> str:
    """Untrusted device text to safe display text: no control characters, bounded."""
    clean = clean_text(text, 10**6)        # also drops escape sequences, invisible characters and lone surrogates
    return " ".join(_CTRL.sub(" ", clean).split())[:limit]


def slug(text: str, fallback: str = "device") -> str:
    s = _SLUG.sub("-", text.lower()).strip("-")[:40]
    return s or fallback


# ----------------------------------------------------------------------------- networks

class ScanError(ValueError):
    """The requested scan is not allowed or cannot run."""


def parse_network(text: str, *, allow_loopback: bool = False) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError as exc:
        raise ScanError("Enter a network like 192.168.1.0/24.") from exc  # privacy-ok
    if net.version != 4:
        raise ScanError("Only IPv4 networks are supported.")
    private = any(net.subnet_of(n) for n in _PRIVATE_NETS)
    if not (private or (allow_loopback and net.subnet_of(_LOOPBACK))):
        raise ScanError("Only private ranges can be scanned: 10.x, 172.16-31.x, 192.168.x or the 100.64 tailnet range.")  # privacy-ok
    if net.num_addresses > MAX_PREFIX_HOSTS:
        raise ScanError(f"That range is too large. Use /22 or smaller (at most {MAX_PREFIX_HOSTS} addresses).")
    return net  # type: ignore[return-value]


def detect_local_ip() -> str | None:
    """Return this machine's own private IPv4 LAN address without sending any packets."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            ip = ipaddress.ip_address(s.getsockname()[0])
    except OSError:
        return None
    if not any(ip in n for n in _PRIVATE_NETS):
        return None
    return str(ip)


def detect_network() -> str | None:
    """Best guess at this machine's LAN as a /24. No packet is sent."""
    local_ip = detect_local_ip()
    if not local_ip:
        return None
    return str(ipaddress.ip_network(f"{local_ip}/24", strict=False))


def _read_arp_ip_to_mac() -> dict[str, str]:
    """Read local Linux /proc/net/arp for IP -> MAC lookup (zero extra packets)."""
    try:
        text = open("/proc/net/arp", encoding="utf-8").read()
    except OSError:
        return {}
    out: dict[str, str] = {}
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip_s, mac_s = parts[0].strip(), parts[3].strip().lower()
        if len(mac_s) == 17 and mac_s != "00:00:00:00:00:00":  # privacy-ok
            out[ip_s] = mac_s
    return out


def detect_default_gateway() -> str | None:
    """Detect the local IPv4 default gateway from the OS routing table without sending any packets."""
    try:
        route_text = open("/proc/net/route", encoding="utf-8").read()
    except OSError:
        return None
    for line in route_text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        dest_hex, gw_hex, flags_hex = parts[1], parts[2], parts[3]
        try:
            flags = int(flags_hex, 16)
            if dest_hex != "00000000" or not (flags & 0x2) or gw_hex == "00000000":
                continue
            raw = bytes.fromhex(gw_hex)
            if len(raw) != 4:
                continue
            # /proc/net/route stores IPv4 addresses in host byte order (little-endian on x86_64/arm64)
            ip_obj = ipaddress.IPv4Address(raw[::-1])
            if any(ip_obj in net for net in _PRIVATE_NETS):
                return str(ip_obj)
        except ValueError:
            continue
    return None


# ----------------------------------------------------------------------------- results

@dataclass
class Evidence:
    """Everything learned about one address. All strings already sanitised."""

    ip: str
    ports: list[int] = field(default_factory=list)
    hostname: str = ""
    ssh_banner: str = ""
    http: dict[int, dict[str, str]] = field(default_factory=dict)   # port -> {server, title, status}
    redfish: dict[str, str] | None = None
    ipmi: bool = False
    ollama: bool = False
    gateway_ip: str = ""
    local_ip: str = ""
    mac: str = ""
    hints: dict[str, str] = field(default_factory=dict)


@dataclass
class Device:
    id: str
    ip: str
    hostname: str
    kind: str
    label: str
    vendor: str
    confidence: str
    ports: list[int]
    evidence: list[str]
    name: str
    section: str                 # config section this becomes
    entry: dict[str, Any]        # config entry (names of secrets only, never secrets)
    needs: list[str]             # environment variables the operator must set
    notes: list[str]
    monitored: bool = False

    def public(self, *, mask: bool = False) -> dict[str, Any]:
        d = {k: getattr(self, k) for k in (
            "id", "ip", "hostname", "kind", "label", "vendor", "confidence", "ports", "evidence", "name",
            "section", "needs", "notes", "monitored")}
        d["entry"] = self.entry
        if mask:
            d["ip"] = mask_ip(self.ip)
        return d


def mask_ip(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(["x", "x", *parts[2:]]) if len(parts) == 4 else "x"


@dataclass
class ScanResult:
    network: str
    hosts_scanned: int
    alive: int
    seconds: float
    devices: list[Device]
    truncated: bool = False


# ----------------------------------------------------------------------------- classification

def _vendor_from_redfish(info: dict[str, str]) -> str:
    blob = " ".join(info.values()).lower()
    for key, vendor in (("dell", "dell"), ("idrac", "dell"), ("hpe", "hpe"), ("hewlett", "hpe"), ("lights-out", "hpe"), ("ilo", "hpe"),
                        ("supermicro", "supermicro"), ("lenovo", "lenovo"), ("openbmc", "openbmc")):
        if key in blob:
            return vendor
    return "auto"


ILO_RE = re.compile(r"(?<![a-z])ilo(?![a-z])")      # "iLO 5", "hpe-ilo-server"; never "silo" or "pilot"


def _titles(ev: Evidence) -> str:
    return " ".join(f"{h.get('title', '')} {h.get('server', '')}" for h in ev.http.values()).lower()


def classify(ev: Evidence) -> tuple[str, str, str, str, list[str]]:
    """-> (kind, vendor, confidence, label detail, evidence lines). Pure and deterministic."""
    blob = _titles(ev)
    ports = set(ev.ports)
    lines: list[str] = []
    if ev.ports:
        lines.append("open ports " + ", ".join(str(p) for p in sorted(ev.ports)))

    # OUI fallback from local ARP MAC (works even without UniFi gateway!)
    oui_vendor, oui_kind = ("", "")
    if ev.mac and len(ev.mac) >= 8:
        oui_vendor, oui_kind = _OUI_HINTS.get(ev.mac[:8].lower(), ("", ""))

    hint_kind = ev.hints.get("likely_kind", "")
    hint_mfg = ev.hints.get("manufacturer", "") or oui_vendor
    is_wireless = ev.hints.get("is_wired") == "false"

    if ev.local_ip and ev.ip == ev.local_ip:
        lines.insert(0, "local host IP of this ClawOps control node")
        return "control-node", "clawops", "high", "", lines
    if ev.redfish is not None:
        vendor = _vendor_from_redfish(ev.redfish)
        lines.insert(0, "Redfish service root answered")
        return "redfish", vendor, "high", ev.redfish.get("Product") or ev.redfish.get("Name", ""), lines
    if 8006 in ports and "proxmox" in blob:
        lines.insert(0, "web console titled Proxmox")
        return "proxmox", "proxmox", "high", "", lines
    # BMC web header/title fallback (e.g. Dell iDRAC/8 Server header if Redfish timed out)
    for needle, vendor in (
        ("idrac", "dell"),
        ("integrated dell remote access", "dell"),
        ("integrated lights-out", "hpe"),
        ("ilo", "hpe"),
        ("openbmc", "openbmc"),
    ):
        if (ILO_RE.search(blob) if needle == "ilo" else needle in blob) and (443 in ports or 80 in ports):
            lines.insert(0, f"BMC web header/title mentions {needle}")
            return "redfish", vendor, "high", "", lines
    if "unifi" in blob or "ubiquiti" in blob:
        is_controller = (
            "unifi os" in blob
            or "unifi network" in blob
            or 8443 in ports
            or 8080 in ports
            or (bool(ev.gateway_ip) and ev.ip == ev.gateway_ip)
            or hint_kind == "unifi"
        )
        if is_controller:
            conf = "high" if ("unifi os" in blob or (bool(ev.gateway_ip) and ev.ip == ev.gateway_ip)) else "medium"
            lines.insert(0, "UniFi OS / Network controller detected")
            return "unifi", "ubiquiti", conf, "", lines
        lines.insert(0, "UniFi access point, switch, or camera (not controller)")
        return "unifi-device", "ubiquiti", "medium", "", lines
    if 18445 in ports:
        lines.insert(0, "clawops-node or clawops-probe port open")
        return "clawops-node", "clawops", "medium", "", lines
    if hint_kind in ("proxmox-vm", "proxmox-lxc"):
        vmid = ev.hints.get("vmid", "")
        pnode = ev.hints.get("proxmox_node", "")
        detail = f"VMID {vmid} on {pnode}".strip() if vmid or pnode else ""
        lines.insert(0, f"Mapped from Proxmox cluster inventory ({detail or hint_kind})")
        return hint_kind, "proxmox", "high", detail, lines
    if ev.ipmi:
        lines.insert(0, "answers an IPMI presence ping")
        return "ipmi", "auto", "high", "", lines
    if 3493 in ports:
        lines.insert(0, "NUT UPS server port open")
        return "ups", "nut", "medium", "", lines
    if ev.ollama:
        lines.insert(0, "Ollama API answered")
        return "ollama", "ollama", "high", "", lines
    for needle, kind, vendor in (
        ("synology", "nas", "synology"), ("truenas", "nas", "truenas"), ("qnap", "nas", "qnap"),
        ("openmediavault", "nas", "openmediavault"), ("unraid", "nas", "unraid"),
        ("opnsense", "router", "opnsense"), ("pfsense", "router", "pfsense"), ("mikrotik", "router", "mikrotik"),
        ("routeros", "router", "mikrotik"), ("openwrt", "router", "openwrt"),
        ("home assistant", "home-assistant", "home-assistant"),
        ("pi-hole", "dns", "pi-hole"), ("adguard", "dns", "adguard"),
    ):
        if needle in blob:
            lines.insert(0, f"web page mentions {needle}")
            return kind, vendor, "medium", "", lines
    if 5000 in ports and 5001 in ports:
        lines.insert(0, "ports 5000 and 5001 open (typical of a NAS web UI)")
        return "nas", "auto", "low", "", lines
    if 631 in ports or 9100 in ports:
        lines.insert(0, "print service port open")
        return "printer", "auto", "medium", "", lines

    # Strongly typed gateway/OUI non-server devices (Ubiquiti infra, VoIP/network gear, cameras, mobile)
    # MUST run BEFORE generic SSH/HTTP so a Grandstream VoIP box or UniFi AP with dropbear is never called 'linux'!
    effective_hint_kind = hint_kind or oui_kind
    if effective_hint_kind == "unifi-device":
        lines.insert(0, f"Ubiquiti hardware ({hint_mfg or 'UniFi'})")
        return "unifi-device", "ubiquiti", "medium", "", lines
    if effective_hint_kind == "network-device":
        lines.insert(0, f"Network/VoIP hardware ({hint_mfg or 'vendor OUI'})")
        return "network-device", slug(hint_mfg, "auto"), "medium", "", lines
    if effective_hint_kind == "camera":
        lines.insert(0, f"Camera/NVR hardware ({hint_mfg or 'vendor OUI'})")
        return "camera", slug(hint_mfg, "auto"), "medium", "", lines
    if effective_hint_kind == "mobile" or (is_wireless and not ev.ssh_banner) or (
        ev.hostname and _MOBILE_NAME_RE.search(ev.hostname) and not ev.ssh_banner
    ):
        via = f"Wi-Fi ({ev.hints.get('essid')})" if ev.hints.get("essid") else "mobile/Wi-Fi fingerprint"
        lines.insert(0, f"Mobile/Wi-Fi client ({via})")
        return "mobile", slug(hint_mfg, "auto") if hint_mfg else "auto", "medium", "", lines
    if effective_hint_kind == "iot":
        lines.insert(0, f"IoT/smart device ({hint_mfg or ev.hostname})")
        return "iot", slug(hint_mfg, "auto") if hint_mfg else "auto", "medium", "", lines

    if ev.ssh_banner:
        flavor = ev.ssh_banner
        lines.insert(0, f"SSH banner: {flavor}")
        fl = flavor.lower()
        if "windows" in fl:
            return "windows", "microsoft", "medium", flavor, lines
        if "dropbear" in fl:
            # Dropbear SSH is typically an embedded appliance/router/AP/VoIP box, not a general Linux server
            return "appliance", slug(hint_mfg, "auto") if hint_mfg else "auto", "medium", flavor, lines
        if effective_hint_kind == "proxmox-guest":
            lines.insert(1, "Proxmox virtual NIC OUI (VM or LXC guest)")
            return "proxmox-guest", "proxmox", "high", flavor, lines
        return "linux", "auto", "medium", flavor, lines

    if effective_hint_kind == "proxmox-guest":
        lines.insert(0, "Proxmox virtual NIC OUI (VM or LXC guest)")
        return "proxmox-guest", "proxmox", "medium", "", lines
    if ev.http:
        lines.insert(0, "answers HTTP")
        return "web", "auto", "low", "", lines
    return "unknown", "auto", "low", "", lines


# ----------------------------------------------------------------------------- suggestions

def _host_url(ip: str, port: int, tls: bool) -> str:
    return f"{'https' if tls else 'http'}://{ip}:{port}" if port not in (80, 443) else f"{'https' if tls else 'http'}://{ip}"


def _generic_entry(name: str, ev: Evidence, label: str) -> dict[str, Any]:
    probes: list[dict[str, Any]] = []
    for p in sorted(ev.ports):
        if p in WEB_PORTS and len(probes) < 6:
            probes.append({"kind": "http", "url": _host_url(ev.ip, p, p in TLS_PORTS), "required": False})
    for p in (22, 445, 631, 9100):
        if p in ev.ports and len(probes) < 8:
            probes.append({"kind": "tcp", "port": p, "required": p == 22 or not probes})
    if not probes:
        probes.append({"kind": "tcp", "port": (sorted(ev.ports) or [22])[0], "required": True})
    if not any(p["required"] for p in probes):
        probes[0]["required"] = True
    return {"name": name, "host": ev.ip, "kind": label[:40], "probes": probes}


def suggest(kind: str, vendor: str, ev: Evidence, name: str, label: str) -> tuple[str, dict[str, Any], list[str], list[str]]:
    """-> (config section, entry, env vars needed, notes)."""
    # Always prefixed: a device that calls itself "github" must not make the collector read GITHUB_TOKEN and send it to it.
    # The address is part of the name too: a device that takes over another one's hostname still gets its own variable
    # names, never the ones an existing target's secret is stored under.
    stamp = hashlib.sha256(ev.ip.encode()).hexdigest()[:8].upper()
    slug_upper = re.sub(r"[^A-Z0-9_]", "_", slug(name).upper())[:30]
    if slug_upper == "NODE" or slug_upper.startswith("NODE_"):
        slug_upper = f"HOST_{slug_upper}"[:30]
    env = f"CLAWOPS_{slug_upper}_{stamp}"
    if kind == "proxmox":
        node_name = ev.hints.get("proxmox_node") or (slug(ev.hostname) if ev.hostname else "pve")
        entry = {"name": name, "url": _host_url(ev.ip, 8006, True), "node": node_name,
                 "token_id_env": f"{env}_TOKEN_ID", "token_secret_env": f"{env}_TOKEN_SECRET", "verify_tls": False}
        return "proxmox_targets", entry, [entry["token_id_env"], entry["token_secret_env"]], [
            "Create a read-only API token in Proxmox (Datacenter > Permissions > API Tokens).",
            "Set `node` to the node name shown in the Proxmox sidebar if it is not the one guessed here."]
    if kind in ("proxmox-vm", "proxmox-lxc"):
        pnode = ev.hints.get("proxmox_node", "")
        vmid = ev.hints.get("vmid", "")
        glabel = f"{label} ({vmid} on {pnode})" if vmid and pnode else label
        return "generic_targets", _generic_entry(name, ev, glabel), [], [
            f"Proxmox guest mapped to {ev.ip} (tracks current node across migrations). Install clawops-node inside for service/package maintenance."]
    if kind == "redfish":
        entry = {"name": name, "transport": "redfish", "vendor": vendor, "url": _host_url(ev.ip, 443, True),
                 "username_env": f"{env}_USER", "password_env": f"{env}_PASS", "verify_tls": False}
        return "idrac_targets", entry, [entry["username_env"], entry["password_env"]], [
            "Use a read-only (Operator or ReadOnly role) account on the management controller."]
    if kind == "ipmi":
        entry = {"name": name, "transport": "ipmi", "vendor": "auto", "ipmitool_host": ev.ip,
                 "username_env": f"{env}_USER", "password_env": f"{env}_PASS"}
        return "idrac_targets", entry, [entry["username_env"], entry["password_env"]], [
            "Needs `ipmitool` installed. Use a read-only IPMI user."]
    if kind == "unifi":
        port = 8443 if 8443 in ev.http else 443
        entry = {"name": name, "url": _host_url(ev.ip, port, True), "api_key_env": f"{env}_API_KEY", "verify_tls": False}
        return "unifi", entry, [entry["api_key_env"]], ["Only one UniFi controller can be monitored. Create a read-only API key."]
    if kind == "clawops-node":
        entry = {"name": name, "url": f"http://{ev.ip}:18445", "token_env": f"{env}_TOKEN", "verify_tls": False}
        return "remote_nodes", entry, [entry["token_env"]], ["Use the token you set as CLAWOPS_NODE_TOKEN on that machine (clawops-node for Linux, clawops-probe for Windows, macOS and BSD)."]
    if kind == "ups":
        entry = {"enabled": True, "name": name, "ups_spec": f"ups@{ev.ip}"}
        return "ups", entry, [], ["Replace `ups` in ups_spec with your UPS name from `upsc -l`. Only one UPS is monitored."]
    if kind == "ollama":
        # Never wired in from a scan: whoever answers on this port would see every triage prompt and choose the gate's
        # verdicts. Set `ollama.url` by hand if this really is your model server.
        return "generic_targets", _generic_entry(name, ev, label), [], [
            "Looks like an Ollama server. ClawOps does not switch to it on its own; set `ollama.url` yourself if you want it."]
    if kind == "windows":
        return "generic_targets", _generic_entry(name, ev, label), [], [
            "Checked by reachability only. Install clawops-probe on this Windows host for full OS/disk/uptime metrics."]
    return "generic_targets", _generic_entry(name, ev, label), [], [
        "Checked by reachability only. Install clawops-node on it later for deeper health data."
        if kind == "linux" else "Checked by reachability only: no login is used."]


def build_devices(evidence: list[Evidence], monitored_hosts: set[str] | None = None) -> list[Device]:
    monitored_hosts = monitored_hosts or set()
    devices: list[Device] = []
    used: set[str] = set()
    for ev in sorted(evidence, key=lambda e: tuple(int(x) for x in e.ip.split("."))):
        kind, vendor, conf, detail, lines = classify(ev)
        label = KIND_LABELS[kind]
        # Never rename a verified BMC to an unrelated stale DHCP alias (e.g. old VM name in UniFi)
        use_hostname = ev.hostname
        if kind in ("redfish", "ipmi") and use_hostname:
            low_h = use_hostname.lower()
            if not any(k in low_h for k in ("idrac", "ilo", "bmc", "ipmi", "r730", "r710", "r630", "r720", "dell", "hpe", "supermicro")):
                use_hostname = ""
        base = slug(use_hostname.split(".")[0]) if use_hostname else f"{slug(vendor if vendor not in ('auto', '') else kind)}-{ev.ip.split('.')[-1]}"
        if use_hostname and kind in ("redfish", "ipmi") and "bmc" not in base:
            base = f"{base}-bmc"
        name, i = base, 2
        while name in used or not _SAFE_NAME.match(name):
            name = f"{slug(kind)}-{ev.ip.split('.')[-1]}" if not _SAFE_NAME.match(name) else f"{base}-{i}"
            i += 1
        used.add(name)
        section, entry, needs, notes = suggest(kind, vendor, ev, name, label)
        if vendor not in ("auto", "") and kind not in ("redfish", "ipmi"):
            label_full = f"{label}"
        else:
            label_full = label
        if detail and kind in ("redfish", "linux", "windows", "proxmox-vm", "proxmox-lxc"):
            lines.append(f"identified as {plain(detail, 60)}")
        if ev.hints.get("summary"):
            lines.append(f"gateway hint: {plain(ev.hints['summary'], 70)}")
        devices.append(Device(
            id=ev.ip, ip=ev.ip, hostname=plain(ev.hostname, 60), kind=kind, label=label_full,
            vendor=vendor if vendor != "auto" else "", confidence=conf, ports=sorted(ev.ports), evidence=lines,
            name=name, section=section, entry=entry, needs=needs, notes=notes, monitored=ev.ip in monitored_hosts))
    return devices


# ----------------------------------------------------------------------------- probes

def _tcp_open(ip: str, port: int, timeout: float) -> str:
    """'open', 'closed' (host answered with a reset) or 'silent'."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "silent"


def sweep_host(ip: str, timeout: float = 0.3, ports: tuple[int, ...] = PORTS) -> tuple[bool, list[int]]:
    """Alive flag and open ports. Gives up after three silent ports so dead addresses are cheap."""
    open_ports: list[int] = []
    silent = 0
    alive = False
    for port in ports:
        state = _tcp_open(ip, port, timeout)
        if state == "open":
            open_ports.append(port); alive = True
        elif state == "closed":
            alive = True
        else:
            silent += 1
            if silent >= 3 and not alive:
                break
    return alive, open_ports


_RMCP_PING = bytes.fromhex("060000ff06000011be80000000")


def ipmi_present(ip: str, timeout: float = 0.6, port: int = 623) -> bool:
    """RMCP/ASF presence ping. A BMC answers with a pong; anything else stays silent."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(_RMCP_PING, (ip, port))
            data, _ = s.recvfrom(256)
            return len(data) >= 8 and data[0] == 0x06 and data[3] == 0x06
    except OSError:
        return False


def ssh_banner(ip: str, timeout: float = 1.0, port: int = 22) -> str:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            line = s.recv(256).split(b"\n", 1)[0].decode("ascii", "replace")
    except OSError:
        return ""
    return plain(line[8:] if line.startswith("SSH-2.0-") else line, 70) if line.startswith("SSH-") else ""


def http_peek(ip: str, port: int, timeout: float = 2.0, path: str = "/") -> tuple[dict[str, str], str]:
    """Plain GET with a TOTAL deadline: a device that dribbles its headers one byte at a time (each byte resets a read
    timeout) is given up on, and its thread is left to die with the process."""
    box: dict[str, tuple[dict[str, str], str]] = {}

    def work() -> None:
        box["r"] = _http_peek(ip, port, timeout, path)

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout + PEEK_DEADLINE_S)
    return box.get("r", ({}, ""))


def _as_done(futures, cancelled):
    """Futures as they finish, but waking up often enough to honour cancel and the scan deadline even if none finish."""
    pending = set(futures)
    while pending and not cancelled():
        done, pending = wait(pending, timeout=0.25, return_when=FIRST_COMPLETED)
        yield from done


def _http_peek(ip: str, port: int, timeout: float = 2.0, path: str = "/") -> tuple[dict[str, str], str]:
    """Plain GET. Returns ({status, server, title}, body_text). No redirects, no credentials, bounded read."""
    scheme = "https" if port in TLS_PORTS else "http"
    url = f"{scheme}://{ip}:{port}{path}"
    try:
        with httpx.Client(timeout=timeout, verify=False, follow_redirects=False, trust_env=False) as client:  # noqa: S501
            with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as resp:
                body = b""
                give_up = time.monotonic() + PEEK_DEADLINE_S      # a device that drips bytes cannot hold a worker forever
                # A compressed reply is never decoded: a few hundred bytes can expand to hundreds of megabytes.
                encoded = resp.headers.get("content-encoding", "identity").strip().lower() not in ("identity", "")
                for chunk in ([] if encoded else [resp.content] if resp.is_stream_consumed else resp.iter_raw()):   # no chunk size: yield whatever has arrived
                    body += chunk
                    if len(body) >= MAX_BODY or time.monotonic() > give_up:
                        break
                text = body[:MAX_BODY].decode("utf-8", "replace")
                m = _TITLE.search(text[:4096])      # bounded: a hostile page cannot make the regex slow
                info = {"status": str(resp.status_code), "server": plain(resp.headers.get("server", ""), 60),
                        "title": plain(m.group(1), 80) if m else ""}
                return info, text
    except (httpx.HTTPError, OSError):
        return {}, ""


def redfish_root(ip: str, timeout: float = 5.0) -> dict[str, str] | None:
    """Probe DMTF Redfish service root with BMC-safe timeout (real iDRAC 8 often needs 2.5-4s)."""
    for port in (443, 80):
        for path in ("/redfish/v1", "/redfish/v1/"):
            info, text = http_peek(ip, port, timeout, path)
            if info.get("status") != "200":
                continue
            try:
                data = json.loads(text)
            except ValueError:
                continue
            if isinstance(data, dict) and "RedfishVersion" in data:
                out = {k: plain(data.get(k, ""), 60) for k in ("Product", "Vendor", "Name", "RedfishVersion") if data.get(k)}
                out.setdefault("Vendor", plain(data.get("Vendor", ""), 60))
                if info.get("server"):
                    out["Server"] = info["server"]
                return out
    return None


def reverse_name(ip: str, timeout: float = 1.0) -> str:
    out: list[str] = []
    def go() -> None:
        try:
            out.append(socket.gethostbyaddr(ip)[0])
        except OSError:
            pass
    t = threading.Thread(target=go, daemon=True)
    t.start(); t.join(timeout)
    return plain(out[0], 60) if out else ""


def fingerprint(ip: str, ports: list[int]) -> Evidence:
    ev = Evidence(ip=ip, ports=sorted(ports))
    if 22 in ports:
        ev.ssh_banner = ssh_banner(ip)
    for port in ports:
        if port in WEB_PORTS:
            info, _ = http_peek(ip, port, timeout=3.0)
            if info:
                ev.http[port] = info
    if 443 in ports or 80 in ports:
        ev.redfish = redfish_root(ip, timeout=5.0)
    if 11434 in ports:
        info, text = http_peek(ip, 11434)
        ev.ollama = "ollama is running" in text.lower()
    if ev.redfish is None:
        ev.ipmi = ipmi_present(ip)
    ev.hostname = reverse_name(ip)
    return ev


# ----------------------------------------------------------------------------- scan

def scan(network: str, *, progress: Callable[[str, int, int], None] | None = None,
         cancel: threading.Event | None = None, monitored_hosts: set[str] | None = None,
         allow_loopback: bool = False, workers: int = 64,
         gateway_ip: str | None = None,
         gateway_hints: dict[str, dict[str, str]] | None = None) -> ScanResult:
    net = parse_network(network, allow_loopback=allow_loopback)
    gw_ip = gateway_ip if gateway_ip is not None else (detect_default_gateway() or "")
    local_ip = detect_local_ip() or ""
    hints_map = gateway_hints or {}
    hosts = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
    started = time.monotonic()
    deadline = started + SCAN_DEADLINE_S
    cancelled = lambda: bool(cancel and cancel.is_set()) or time.monotonic() > deadline  # noqa: E731
    note = progress or (lambda *_: None)

    alive: dict[str, list[int]] = {}
    done = 0
    note("Checking addresses", 0, len(hosts))
    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {pool.submit(sweep_host, h): h for h in hosts}
        for fut in _as_done(futures, cancelled):
            done += 1
            if cancelled():
                for f in futures:
                    f.cancel()
                break
            ok, open_ports = fut.result()
            if ok:
                alive[futures[fut]] = open_ports
            if done % 8 == 0 or done == len(hosts):
                note("Checking addresses", done, len(hosts))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)       # never wait on a stuck device

    evidence: list[Evidence] = []
    arp_macs = _read_arp_ip_to_mac()
    items = list(alive.items())
    note("Identifying devices", 0, len(items))
    pool = ThreadPoolExecutor(max_workers=min(16, max(1, len(items))))
    try:
        futures = {pool.submit(fingerprint, ip, ports): ip for ip, ports in items}
        done = 0
        for fut in _as_done(futures, cancelled):
            done += 1
            if cancelled():
                for f in futures:
                    f.cancel()
                break
            ip = futures[fut]
            try:
                ev = fut.result()
            except Exception:  # one odd device must not abort the scan
                ev = Evidence(ip=ip, ports=alive[ip])
            ev.gateway_ip = gw_ip
            ev.local_ip = local_ip
            ev.mac = arp_macs.get(ip, "")
            if ip in hints_map:
                ev.hints = {k: plain(v, 80) for k, v in hints_map[ip].items() if isinstance(k, str) and v}
                if not ev.hostname and ev.hints.get("hostname"):
                    ev.hostname = ev.hints["hostname"]
            evidence.append(ev)
            note("Identifying devices", done, len(items))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    devices = build_devices(evidence, monitored_hosts)
    return ScanResult(network=str(net), hosts_scanned=len(hosts), alive=len(alive),
                      seconds=round(time.monotonic() - started, 1), devices=devices, truncated=cancelled())


# ----------------------------------------------------------------------------- config

SINGLE_SECTIONS = ("unifi", "headscale", "ups", "ollama")
LIST_SECTIONS = ("proxmox_targets", "idrac_targets", "remote_nodes", "generic_targets")


def monitored_hosts(config: ClawOpsConfig) -> set[str]:
    """Addresses already covered by the loaded config, so the scan can flag them."""
    from urllib.parse import urlparse
    out: set[str] = set()
    urls = [t.url for t in config.proxmox_targets] + [t.url for t in config.idrac_targets] + [t.url for t in config.remote_nodes]
    for opt in (config.unifi, config.headscale):
        if opt is not None:
            urls.append(opt.url)
    for u in urls:
        if u:
            out.add(urlparse(u).hostname or "")
    out.update(t.ipmitool_host or "" for t in config.idrac_targets)
    out.update(t.host for t in config.generic_targets)
    if config.ups.enabled and "@" in config.ups.ups_spec:
        out.add(config.ups.ups_spec.split("@", 1)[1])
    out.discard("")
    return out


def configured_targets(config: ClawOpsConfig) -> list[dict[str, str]]:
    rows = [{"name": t.name, "type": "Proxmox VE", "host": _host(t.url)} for t in config.proxmox_targets]
    rows += [{"name": t.name, "type": f"BMC ({t.transport})", "host": t.ipmitool_host or _host(t.url)} for t in config.idrac_targets]
    rows += [{"name": t.name, "type": "ClawOps node", "host": _host(t.url)} for t in config.remote_nodes]
    rows += [{"name": t.name, "type": t.kind, "host": t.host} for t in config.generic_targets]
    if config.unifi:
        rows.append({"name": config.unifi.name, "type": "UniFi", "host": _host(config.unifi.url)})
    if config.headscale:
        rows.append({"name": config.headscale.name, "type": "Headscale", "host": _host(config.headscale.url)})
    if config.ups.enabled:
        rows.append({"name": config.ups.name, "type": "UPS (NUT)", "host": config.ups.ups_spec.split("@")[-1]})
    return rows


def _host(url: str) -> str:
    from urllib.parse import urlparse
    return urlparse(url).hostname or ""


@dataclass
class Selection:
    device: Device
    name: str


def _reserved_names(cfg: dict[str, Any]) -> set[str]:
    """Names the single-target sections already use (their defaults, or what the file sets). A discovered host called
    `local-workstation` would otherwise collide with the workstation check and the config would not load."""
    base = ClawOpsConfig()
    names = {base.workstation.name, base.os_info.name, base.ups.name, base.storage_probe.name}
    for key in ("workstation", "os_info", "ups", "storage_probe", "unifi", "headscale"):
        section = cfg.get(key)
        if isinstance(section, dict) and isinstance(section.get("name"), str):
            names.add(section["name"].strip())
    return names


def build_config(selected: list[Selection], *, validate: bool = True) -> tuple[dict[str, Any], list[str], list[str]]:
    """-> (config dict, env vars to set, notes). Raises ValueError when the result would not load."""
    cfg: dict[str, Any] = {"mode": "live"}
    needs: list[str] = []
    notes: list[str] = []
    used_names: set[str] = set()
    reserved = _reserved_names({})
    for sel in selected:
        d = sel.device
        entry = json.loads(json.dumps(d.entry))
        if "name" in entry and d.section not in SINGLE_SECTIONS and sel.name in reserved:
            renamed = f"{sel.name}-device"
            notes.append(f"{sel.name} is a name the built-in checks use, so this device is called {renamed}.")
            sel = Selection(d, renamed)
        if "name" in entry:
            if not _SAFE_NAME.match(sel.name):
                raise ValueError(f"Name {sel.name!r} may use letters, digits, dot, dash and underscore only.")
            if sel.name in used_names:
                raise ValueError(f"Two devices are both named {sel.name!r}. Give each device its own name.")
            used_names.add(sel.name)
            entry["name"] = sel.name
        if d.section in SINGLE_SECTIONS:
            if d.section in cfg:
                notes.append(f"Only one {d.section} entry is supported; kept the first and skipped {sel.name}.")
                continue
            cfg[d.section] = entry
        else:
            cfg.setdefault(d.section, []).append(entry)
        needs += [n for n in d.needs if n not in needs]
        notes += [n for n in d.notes if n not in notes]
    if validate:
        ClawOpsConfig.model_validate(cfg)
    return cfg, needs, notes


def render_yaml(cfg: dict[str, Any], needs: list[str], notes: list[str]) -> str:
    head = ["# Generated by ClawCenterOPS device discovery. Review before use.",
            "# Secrets are NOT stored here: each *_env value is the NAME of an environment variable.",
            "# Keep this file out of git (config/clawops.local.yaml is already ignored)."]
    if needs:
        head += ["#", "# Set these environment variables before running `clawops`:"] + [f"#   {n}" for n in needs]
    return "\n".join(head) + "\n\n" + yaml.safe_dump(cfg, sort_keys=False, default_flow_style=False)


def _ident(e: dict[str, Any]) -> str | None:
    """The address a target points at, without scheme or port, so the same device is recognised under any name."""
    raw = e.get("host") or e.get("ipmitool_host") or e.get("url") or ""
    raw = str(raw)
    host = urlsplit(raw if "//" in raw else f"//{raw}").hostname
    return host.lower() if host else None


def merge_config(existing: dict[str, Any], new: dict[str, Any]) -> tuple[dict[str, Any], list[str], list[str]]:
    """Append new targets to an existing config dict without duplicating or overwriting. -> (merged, added, skipped).

    A device already present (same address) is skipped. A new device whose *name* is already used anywhere in the
    config gets a numeric suffix, because target names become reading ids and must be unique across all sections.
    """
    merged = json.loads(json.dumps(existing))
    added: list[str] = []
    skipped: list[str] = []
    list_keys = [k for k, v in {**merged, **new}.items() if isinstance(v, list)]
    taken = {e.get("name") for k in list_keys for e in merged.get(k, []) if isinstance(e, dict)} | _reserved_names(merged)
    for key, val in new.items():
        if key == "mode":
            merged.setdefault("mode", val)
        elif key in SINGLE_SECTIONS:
            cur = merged.get(key)
            if cur and not (isinstance(cur, dict) and cur.get("enabled") is False):
                skipped.append(key)
            else:
                merged[key] = val
                added.append(key)
        else:
            cur = merged.setdefault(key, [])
            have = {_ident(e) for k in list_keys for e in merged.get(k, []) if isinstance(e, dict)} - {None}
            for e in val:
                addr = _ident(e)
                if addr and addr in have:
                    skipped.append(f"{key}:{e.get('name')}")
                    continue
                name = e.get("name")
                if name in taken:
                    n = 2
                    while f"{name}-{n}" in taken:
                        n += 1
                    e = {**e, "name": f"{name}-{n}"}
                taken.add(e.get("name"))
                if addr:
                    have.add(addr)
                cur.append(e)
                added.append(f"{key}:{e.get('name')}")
    return merged, added, skipped
