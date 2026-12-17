"""Audit 3 repros: OpenShell policies and Containerfile (openshell/*).

Oracle: the real YAML files, evaluated by a small path matcher that follows the glob rules
the policy comments rely on: `*` = exactly one path segment, `**` = zero or more segments.
ASSUMPTION: OpenShell's L7 proxy uses the same semantics. Confirm with
`openshell sandbox exec` against a live sandbox before relying on these results.
Each test FAILS (RED) until the policy is fixed. See docs/AUDIT_LOG.md rows P1-P5.
"""
import re
from fnmatch import fnmatchcase
from pathlib import Path

import pytest
import yaml

OS_DIR = Path(__file__).resolve().parent.parent / "openshell"
BASE = "policy.yaml"
WAN2 = "policy-wan2-lockdown.yaml"
HEADSCALE = "policy-headscale.yaml"


def load(name):
    return yaml.safe_load((OS_DIR / name).read_text())


def glob_match(pattern, path):
    pat = [s for s in pattern.split("/") if s != ""]
    seg = [s for s in path.split("?")[0].split("/") if s != ""]

    def rec(i, j):
        if i == len(pat):
            return j == len(seg)
        if pat[i] == "**":
            return any(rec(i + 1, k) for k in range(j, len(seg) + 1))
        return j < len(seg) and fnmatchcase(seg[j], pat[i]) and rec(i + 1, j + 1)

    return rec(0, 0)


def allows(policy, host, port, method, path):
    for net in policy["network_policies"].values():
        for ep in net["endpoints"]:
            if ep["host"] == host and ep["port"] == port:
                for rule in ep.get("rules", []):
                    a = rule["allow"]
                    if a["method"] == method and glob_match(a["path"], path):
                        return True
    return False


# P1: policy*.yaml `landlock: compatibility: best_effort` silently drops filesystem
# confinement on kernels without (enough) Landlock support.
@pytest.mark.parametrize("name", [BASE, WAN2, HEADSCALE])
def test_p1_landlock_is_a_hard_requirement(name):
    assert load(name)["landlock"]["compatibility"] != "best_effort", name


# P2: discord rule `POST /api/webhooks/**` lets any allowed binary (python, curl) post to ANY
# webhook, i.e. an attacker-controlled one. Pin the webhook ID segment.
@pytest.mark.parametrize("name", [BASE, WAN2])
def test_p2_discord_rule_not_open_to_arbitrary_webhooks(name):
    pol = load(name)
    attacker = "/api/webhooks/999999999999999999/attacker-controlled-token"
    assert not allows(pol, "discord.com", 443, "POST", attacker)


# P3: `GET /api2/json/nodes/**` also allows guest-agent file reads and console sockets.
# Only the paths the adapter uses (clawops/adapters/proxmox.py) should be allowed.
@pytest.mark.parametrize("name", [BASE, WAN2])
def test_p3_proxmox_get_is_narrowed_to_adapter_paths(name):
    pol = load(name)
    host, port = "host.openshell.internal", 18006
    for ok in ("status", "disks/zfs", "apt/update", "syslog"):
        assert allows(pol, host, port, "GET", f"/api2/json/nodes/pve/{ok}"), ok
    for bad in ("qemu/100/agent/file-read", "qemu/100/agent/exec-status", "vncwebsocket"):
        assert not allows(pol, host, port, "GET", f"/api2/json/nodes/pve/{bad}"), bad


# P4: `GET /*/redfish/v1/**` exposes the BMC account list and sessions.
@pytest.mark.parametrize("name", [BASE, WAN2])
def test_p4_redfish_get_excludes_accounts_and_sessions(name):
    pol = load(name)
    host, port = "host.openshell.internal", 18443
    for ok in ("Chassis/System.Embedded.1/Thermal", "Systems/System.Embedded.1", "Managers/iDRAC.Embedded.1"):
        assert allows(pol, host, port, "GET", f"/r730-1/redfish/v1/{ok}"), ok
    for bad in ("AccountService/Accounts", "SessionService/Sessions"):
        assert not allows(pol, host, port, "GET", f"/r730-1/redfish/v1/{bad}"), bad


# P5: the policy comments say the sandbox image is "pinned", but the base image is a floating tag.
def test_p5_container_base_image_pinned_by_digest():
    first = next(l for l in (OS_DIR / "Containerfile").read_text().splitlines() if l.startswith("FROM"))
    assert re.search(r"@sha256:[0-9a-f]{64}", first), first
