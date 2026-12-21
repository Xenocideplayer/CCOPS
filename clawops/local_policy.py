"""Generate gitignored NVIDIA OpenShell L7 policies directly from local hardware config.

Never commits real LAN IPs, tailnet IPs, or hostnames to git. Generates both:
  - Normal WAN1 policy (strictly read-only hardware + scoped staging installs/upgrades)
  - WAN2 / UPS on-battery lockdown policy (revokes all mutating POST rules at L7)
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import yaml

from clawops.config import ClawOpsConfig

_SAFE_KEY_RE = re.compile(r"[^a-z0-9_]+")
_SAFE_HOSTNAME_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)
_DEFAULT_BINARIES = [
    {"path": "/usr/local/bin/python3.12"},
    {"path": "/usr/local/bin/python3"},
    {"path": "/usr/bin/python3"},
    {"path": "/usr/bin/curl"},
]
_READONLY_FS = [
    "/usr",
    "/usr/local",
    "/lib",
    "/lib64",
    "/bin",
    "/app",
    "/etc/ssl/certs",
    "/etc/ca-certificates",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/services",
    "/sys/fs/cgroup",
]


def _slug(name: str) -> str:
    return _SAFE_KEY_RE.sub("_", name.lower()).strip("_") or "target"


def _parse_endpoint(url: str) -> tuple[str, int, list[str]]:
    """Extract (host, port, allowed_ips) from URL; maps localhost to host.openshell.internal."""
    parsed = urlparse(url)
    raw_host = (parsed.hostname or "").strip()
    if not raw_host:
        raise ValueError(f"Invalid target URL (missing host): {url!r}")
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port or default_port

    if raw_host in ("127.0.0.1", "localhost", "::1"):
        return (
            "host.openshell.internal",
            port,
            ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],  # privacy-ok
        )

    # Check if host is an IP literal vs DNS hostname
    try:
        addr = ipaddress.ip_address(raw_host)
    except ValueError:
        if not _SAFE_HOSTNAME_RE.match(raw_host):
            raise ValueError(f"Invalid hostname in target URL: {raw_host!r}")
        # Hostname: scope allowed_ips to RFC1918 + Headscale CGNAT for internal lab domains
        if raw_host.endswith((".internal", ".local", ".lan", ".arpa", ".ts.net")):
            return (
                raw_host,
                port,
                ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"],  # privacy-ok
            )
        raise ValueError(
            f"Refusing to generate OpenShell endpoint for unpinned public hostname '{raw_host}'. "
            "Use a private RFC1918/Headscale IP or internal DNS domain (.internal/.local/.lan/.ts.net)."
        )

    if isinstance(addr, ipaddress.IPv4Address):
        tailnet = ipaddress.ip_network("100.64.0.0/10")
        if addr in tailnet:
            return raw_host, port, [f"{raw_host}/32"]
        if addr.is_private and not addr.is_link_local:
            return raw_host, port, [f"{raw_host}/32"]
    raise ValueError(
        f"Refusing to generate OpenShell endpoint for unsafe/public literal IP '{raw_host}'. "
        "Use a private RFC1918/Headscale IP or explicit DNS hostname."
    )


def _endpoint_block(
    host: str,
    port: int,
    allowed_ips: list[str],
    rules: list[dict[str, Any]],
) -> dict[str, Any]:
    ep: dict[str, Any] = {
        "host": host,
        "port": port,
        "protocol": "rest",
        "enforcement": "enforce",
        "rules": rules,
    }
    if allowed_ips:
        ep["allowed_ips"] = allowed_ips
    return ep


_LITERAL_PATH_RE = re.compile(r"/[A-Za-z0-9._~/-]*")


def _generic_probe_path(url: str) -> str:
    """The one path the generic probe requests. Refuses what a literal path rule cannot pin down.

    A path rule does not constrain the query string, and on smart plugs the query is the command.
    """
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query or parsed.params or not _LITERAL_PATH_RE.fullmatch(path) or ".." in path or "//" in path:
        raise ValueError("the probe url has a query string or a path that cannot be allowed exactly")
    return path


def build_openshell_policy(
    config: ClawOpsConfig, *, lockdown: bool = False, warnings: list[str] | None = None
) -> dict[str, Any]:
    """Build a version: 1 OpenShell policy dictionary from ClawOpsConfig.

    `warnings` receives one line per generic probe that got no rule (the sandbox then cannot reach it).
    """
    net: dict[str, Any] = {}

    # 1. Proxmox VE targets (strictly GET-only node/ZFS/update/syslog telemetry + optional canary)
    for idx, pve in enumerate(config.proxmox_targets):
        host, port, ips = _parse_endpoint(pve.url)
        rules: list[dict[str, Any]] = [
            {"allow": {"method": "GET", "path": "/api2/json/cluster/status"}},
            {"allow": {"method": "GET", "path": "/api2/json/cluster/resources"}},
            {"allow": {"method": "GET", "path": "/api2/json/nodes/*/status"}},
            {"allow": {"method": "GET", "path": "/api2/json/nodes/*/disks/zfs"}},
            {"allow": {"method": "GET", "path": "/api2/json/nodes/*/apt/update"}},
            {"allow": {"method": "GET", "path": "/api2/json/nodes/*/syslog"}},
            {"allow": {"method": "GET", "path": "/api2/json/nodes/*/lxc/*/interfaces"}},
            {"allow": {"method": "GET", "path": "/api2/json/nodes/*/qemu/*/config"}},
            {"allow": {"method": "GET", "path": "/api2/json/nodes/*/hardware/usb"}},
        ]
        if pve.canary_service_url:
            rules.append({"allow": {"method": "GET", "path": "/canary/**"}})
            rules.append({"allow": {"method": "POST", "path": "/canary/rollback"}})
            if not lockdown:
                rules.append({"allow": {"method": "POST", "path": "/canary/snapshot"}})
                rules.append({"allow": {"method": "POST", "path": "/canary/deploy"}})
        # Opt-in OS template cloning: emit one exact rule per configured template ID on pve.node; revoked in lockdown
        if pve.allowed_os_templates and not lockdown:
            for tid in sorted(set(pve.allowed_os_templates.values())):
                rules.append(
                    {"allow": {"method": "POST", "path": f"/api2/json/nodes/{pve.node}/qemu/{tid}/clone"}}
                )
        key = f"proxmox_{idx}_{_slug(pve.name)}"
        net[key] = {
            "name": key.replace("_", "-"),
            "endpoints": [_endpoint_block(host, port, ips, rules)],
            "binaries": list(_DEFAULT_BINARIES),
        }

    # 2. Dell iDRAC / Multi-vendor Redfish targets — STRICTLY GET-ONLY telemetry (zero Reset/Accounts!)
    for idx, bmc in enumerate(config.idrac_targets):
        if bmc.transport != "redfish" or not bmc.url:
            continue
        host, port, ips = _parse_endpoint(bmc.url)
        rules = [
            {"allow": {"method": "GET", "path": "/redfish/v1"}},
            {"allow": {"method": "GET", "path": "/redfish/v1/Chassis"}},
            {"allow": {"method": "GET", "path": "/redfish/v1/Chassis/**"}},
            {"allow": {"method": "GET", "path": "/redfish/v1/Systems"}},
            {"allow": {"method": "GET", "path": "/redfish/v1/Systems/**"}},
            {"allow": {"method": "GET", "path": "/redfish/v1/Managers"}},
            {"allow": {"method": "GET", "path": "/redfish/v1/Managers/*/LogServices/Sel/Entries"}},
            {"allow": {"method": "GET", "path": "/*/redfish/v1"}},
            {"allow": {"method": "GET", "path": "/*/redfish/v1/Chassis"}},
            {"allow": {"method": "GET", "path": "/*/redfish/v1/Chassis/**"}},
            {"allow": {"method": "GET", "path": "/*/redfish/v1/Systems"}},
            {"allow": {"method": "GET", "path": "/*/redfish/v1/Systems/**"}},
            {"allow": {"method": "GET", "path": "/*/redfish/v1/Managers"}},
            {"allow": {"method": "GET", "path": "/*/redfish/v1/Managers/*/LogServices/Sel/Entries"}},
        ]
        key = f"bmc_{idx}_{_slug(bmc.name)}"
        net[key] = {
            "name": key.replace("_", "-"),
            "endpoints": [_endpoint_block(host, port, ips, rules)],
            "binaries": list(_DEFAULT_BINARIES),
        }

    # 3. UniFi Controller Dual-WAN — STRICTLY GET-ONLY
    if config.unifi is not None:
        host, port, ips = _parse_endpoint(config.unifi.url)
        key = f"unifi_{_slug(config.unifi.name)}"
        net[key] = {
            "name": key.replace("_", "-"),
            "endpoints": [
                _endpoint_block(
                    host,
                    port,
                    ips,
                    [{"allow": {"method": "GET", "path": "/proxy/network/api/s/*/stat/**"}}],
                )
            ],
            "binaries": list(_DEFAULT_BINARIES),
        }

    # 4. Headscale Control Plane — STRICTLY GET /api/v1/node ONLY
    if config.headscale is not None:
        host, port, ips = _parse_endpoint(config.headscale.url)
        key = f"headscale_{_slug(config.headscale.name)}"
        net[key] = {
            "name": key.replace("_", "-"),
            "endpoints": [
                _endpoint_block(
                    host,
                    port,
                    ips,
                    [{"allow": {"method": "GET", "path": "/api/v1/node"}}],
                )
            ],
            "binaries": list(_DEFAULT_BINARIES),
        }

    # 5. Remote Linux/VPS staging nodes running clawops-node (typed REST only; POST revoked on lockdown)
    for idx, node in enumerate(config.remote_nodes):
        host, port, ips = _parse_endpoint(node.url)
        rules = [
            {"allow": {"method": "GET", "path": "/v1/health"}},
            {"allow": {"method": "GET", "path": "/v1/diagnose"}},
        ]
        if not lockdown:
            rules.extend(
                [
                    {"allow": {"method": "POST", "path": "/v1/maintenance/install"}},
                    {"allow": {"method": "POST", "path": "/v1/maintenance/upgrade"}},
                    {"allow": {"method": "POST", "path": "/v1/maintenance/restart"}},
                    {"allow": {"method": "POST", "path": "/v1/maintenance/cleanup"}},
                ]
            )
        key = f"node_{idx}_{_slug(node.name)}"
        net[key] = {
            "name": key.replace("_", "-"),
            "endpoints": [_endpoint_block(host, port, ips, rules)],
            "binaries": list(_DEFAULT_BINARIES),
        }

    # 5b. Generic HTTP/HTTPS targets — GET of the exact configured probe path only (normal & lockdown).
    # Never a wildcard: some plugs and relays switch power on a plain GET.
    for idx, gen in enumerate(config.generic_targets):
        endpoints: list[dict[str, Any]] = []
        rules_by_ep: dict[tuple[str, int], list[dict[str, Any]]] = {}
        for probe in gen.probes:
            if probe.kind != "http" or not probe.url:
                continue
            try:
                host, port, ips = _parse_endpoint(probe.url)
                rule = {"allow": {"method": "GET", "path": _generic_probe_path(probe.url)}}
            except ValueError as exc:
                if warnings is not None:
                    warnings.append(f"generic target {gen.name}: no rule for one http probe ({exc})")
                continue
            if (host, port) in rules_by_ep:
                if rule not in rules_by_ep[(host, port)]:
                    rules_by_ep[(host, port)].append(rule)
                continue
            rules_by_ep[(host, port)] = [rule]
            endpoints.append(_endpoint_block(host, port, ips, rules_by_ep[(host, port)]))
        if endpoints:
            key = f"generic_{idx}_{_slug(gen.name)}"
            net[key] = {
                "name": key.replace("_", "-"),
                "endpoints": endpoints,
                "binaries": list(_DEFAULT_BINARIES),
            }

    # 6. Local Ollama Inference
    o_host, o_port, o_ips = _parse_endpoint(config.ollama.url)
    net["local_ollama"] = {
        "name": "local-ollama-inference",
        "endpoints": [
            _endpoint_block(
                o_host,
                o_port,
                o_ips,
                [
                    {"allow": {"method": "GET", "path": "/api/tags"}},
                    {"allow": {"method": "POST", "path": "/api/generate"}},
                    {"allow": {"method": "POST", "path": "/api/chat"}},
                ],
            )
        ],
        "binaries": list(_DEFAULT_BINARIES),
    }

    return {
        "version": 1,
        "filesystem_policy": {
            "include_workdir": True,
            "read_only": list(_READONLY_FS),
            "read_write": ["/sandbox", "/tmp", "/var/tmp"],
        },
        "landlock": {"compatibility": "hard_requirement"},
        "network_policies": net,
    }


class _NoAliasDumper(yaml.SafeDumper):
    """Disable YAML anchors/aliases so OpenShell's anti-YAML-bomb parser always accepts output."""

    def ignore_aliases(self, data: Any) -> bool:
        return True


def render_policy_yaml(config: ClawOpsConfig, *, lockdown: bool = False) -> str:
    """Serialize generated OpenShell policy to anchor-free YAML."""
    warnings: list[str] = []
    policy = build_openshell_policy(config, lockdown=lockdown, warnings=warnings)
    header = (
        "# AUTO-GENERATED LOCAL OPENSHELL POLICY (GITIGNORED — DO NOT COMMIT)\n"
        f"# Mode: {'WAN2 / UPS ON-BATTERY LOCKDOWN' if lockdown else 'NORMAL WAN1'}\n"
        + "".join(f"# WARNING: {' '.join(w.split())}\n" for w in warnings)
    )
    body = yaml.dump(
        policy,
        Dumper=_NoAliasDumper,
        sort_keys=False,
    )
    return header + body
