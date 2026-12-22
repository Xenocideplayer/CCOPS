"""Tests for local OpenShell policy rendering (real openshell policy lint + lockdown invariants)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from clawops.config import (
    ClawOpsConfig,
    HeadscaleTargetConfig,
    IdracTargetConfig,
    ProxmoxTargetConfig,
    RemoteNodeConfig,
    UnifiTargetConfig,
)
from clawops.local_policy import build_openshell_policy, render_policy_yaml


def _sample_local_config() -> ClawOpsConfig:
    return ClawOpsConfig(
        mode="live",
        proxmox_targets=[
            ProxmoxTargetConfig(name="r730-1", url="https://r730-1.lab.internal:8006", node="pve1"),
            ProxmoxTargetConfig(name="r730-2", url="https://r730-2.lab.internal:8006", node="pve2"),
        ],
        idrac_targets=[
            IdracTargetConfig(name="r730-1-idrac", transport="redfish", url="https://r730-1-idrac.lab.internal:443"),
            IdracTargetConfig(name="r710-ipmi", transport="ipmi", ipmitool_host="r710-idrac.lab.internal"),
        ],
        unifi=UnifiTargetConfig(name="unifi-udm", url="https://unifi.lab.internal:443"),
        headscale=HeadscaleTargetConfig(name="hs", url="https://hs.tailnet.internal:18446"),
        remote_nodes=[
            RemoteNodeConfig(name="r730-staging-lxc", url="http://r730-staging.tailnet.internal:18445"),
        ],
    )


def test_generated_local_and_lockdown_policies_pass_real_openshell_lint(tmp_path: Path) -> None:
    cfg = _sample_local_config()
    normal_yaml = render_policy_yaml(cfg, lockdown=False)
    lockdown_yaml = render_policy_yaml(cfg, lockdown=True)

    normal_file = tmp_path / "policy.local.yaml"
    lockdown_file = tmp_path / "policy.local-wan2-lockdown.yaml"
    normal_file.write_text(normal_yaml, encoding="utf-8")
    lockdown_file.write_text(lockdown_yaml, encoding="utf-8")

    # Verify structural invariants
    normal = yaml.safe_load(normal_yaml)
    lockdown = yaml.safe_load(lockdown_yaml)

    # iDRAC & UniFi & Headscale are strictly GET-only; IPMI target skipped from HTTP network_policies
    assert "bmc_0_r730_1_idrac" in normal["network_policies"]
    assert "bmc_1_r710_ipmi" not in normal["network_policies"]
    for key in ("bmc_0_r730_1_idrac", "unifi_unifi_udm", "headscale_hs"):
        for ep in normal["network_policies"][key]["endpoints"]:
            assert all(r["allow"]["method"] == "GET" for r in ep["rules"])

    # Staging node allows POST /v1/maintenance/install in normal mode, revoked in lockdown mode
    normal_node_methods = [
        (r["allow"]["method"], r["allow"]["path"])
        for r in normal["network_policies"]["node_0_r730_staging_lxc"]["endpoints"][0]["rules"]
    ]
    lockdown_node_methods = [
        (r["allow"]["method"], r["allow"]["path"])
        for r in lockdown["network_policies"]["node_0_r730_staging_lxc"]["endpoints"][0]["rules"]
    ]
    assert ("POST", "/v1/maintenance/install") in normal_node_methods
    assert ("POST", "/v1/maintenance/install") not in lockdown_node_methods
    assert ("GET", "/v1/health") in lockdown_node_methods

    openshell_bin = shutil.which("openshell")
    if not openshell_bin:
        pytest.skip("openshell CLI not installed")

    for path in (normal_file, lockdown_file):
        proc = subprocess.run(
            [openshell_bin, "policy", "lint", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"openshell policy lint failed ({path}): {proc.stdout}\n{proc.stderr}"


def test_local_policy_rejects_public_literal_ip() -> None:
    cfg = ClawOpsConfig(
        remote_nodes=[RemoteNodeConfig(name="bad", url="http://8.8.8.8:18445")],
    )
    with pytest.raises(ValueError, match="unsafe/public literal IP"):
        build_openshell_policy(cfg)


def test_redteam_w1_local_policy_rejects_unpinned_public_dns_by_default() -> None:
    """Wave-1 regression: build_openshell_policy must refuse non-internal public DNS hostnames
    with empty allowed_ips unless explicitly opted in."""
    cfg = ClawOpsConfig(
        proxmox_targets=[ProxmoxTargetConfig(name="bad-dns", url="https://evil.example.com:443")],
    )
    with pytest.raises(ValueError, match="unpinned public hostname"):
        build_openshell_policy(cfg)


def test_local_policy_emits_scoped_template_clone_and_revokes_on_lockdown(tmp_path: Path) -> None:
    """Opt-in allowed_os_templates emits exact per-template POST /nodes/<node>/qemu/<tid>/clone
    rules in normal mode (no wildcard) and automatically revokes them in WAN2/UPS lockdown mode."""
    cfg = ClawOpsConfig(
        proxmox_targets=[
            ProxmoxTargetConfig(
                name="r730-1",
                url="https://r730-1.lab.internal:8006",
                node="pve1",
                allowed_os_templates={"debian-12": 9000, "ubuntu-24.04": 9001},
            )
        ]
    )
    normal = yaml.safe_load(render_policy_yaml(cfg, lockdown=False))
    lockdown = yaml.safe_load(render_policy_yaml(cfg, lockdown=True))

    normal_rules = [
        (r["allow"]["method"], r["allow"]["path"])
        for r in normal["network_policies"]["proxmox_0_r730_1"]["endpoints"][0]["rules"]
    ]
    lockdown_rules = [
        (r["allow"]["method"], r["allow"]["path"])
        for r in lockdown["network_policies"]["proxmox_0_r730_1"]["endpoints"][0]["rules"]
    ]
    assert ("POST", "/api2/json/nodes/pve1/qemu/9000/clone") in normal_rules
    assert ("POST", "/api2/json/nodes/pve1/qemu/9001/clone") in normal_rules
    assert ("POST", "/api2/json/nodes/*/qemu/9*/clone") not in normal_rules
    assert ("POST", "/api2/json/nodes/pve1/qemu/9002/clone") not in normal_rules
    assert ("POST", "/api2/json/nodes/pve1/qemu/9000/clone") not in lockdown_rules
    assert ("POST", "/api2/json/nodes/pve1/qemu/9001/clone") not in lockdown_rules

    openshell_bin = shutil.which("openshell")
    if openshell_bin:
        p = tmp_path / "policy.tpl.yaml"
        p.write_text(render_policy_yaml(cfg, lockdown=False), encoding="utf-8")
        proc = subprocess.run([openshell_bin, "policy", "lint", str(p)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, proc.stdout + proc.stderr


def test_local_policy_emits_get_only_rules_for_generic_http_targets(tmp_path: Path) -> None:
    """Generic HTTP/HTTPS targets receive strictly GET-only OpenShell egress rules in both normal
    and lockdown modes, passing real openshell policy lint."""
    from clawops.config import GenericProbeConfig, GenericTargetConfig

    cfg = ClawOpsConfig(
        generic_targets=[
            GenericTargetConfig(
                name="home-assistant",
                host="ha.lab.internal",
                kind="smart-home",
                probes=[
                    GenericProbeConfig(kind="http", url="http://ha.lab.internal:8123/", required=True),
                    GenericProbeConfig(kind="tcp", port=22, required=False),
                ],
            )
        ]
    )
    for lockdown in (False, True):
        rendered = render_policy_yaml(cfg, lockdown=lockdown)
        doc = yaml.safe_load(rendered)
        assert "generic_0_home_assistant" in doc["network_policies"]
        eps = doc["network_policies"]["generic_0_home_assistant"]["endpoints"]
        assert len(eps) == 1
        assert eps[0]["port"] == 8123
        assert eps[0]["rules"] == [{"allow": {"method": "GET", "path": "/"}}]
        openshell_bin = shutil.which("openshell")
        if openshell_bin:
            p = tmp_path / f"policy.gen.{lockdown}.yaml"
            p.write_text(rendered, encoding="utf-8")
            proc = subprocess.run([openshell_bin, "policy", "lint", str(p)], capture_output=True, text=True, check=False)
            assert proc.returncode == 0, proc.stdout + proc.stderr


def test_generic_rules_allow_only_the_exact_probe_paths_and_skip_what_cannot_be_pinned() -> None:
    """A plug that switches on a plain GET must not be reachable beyond its configured probe path, and one target that
    cannot get a rule (public name, query string, wildcard path) is skipped with a warning, not fatal."""
    from clawops.config import GenericProbeConfig, GenericTargetConfig

    def target(name: str, *urls: str) -> GenericTargetConfig:
        return GenericTargetConfig(name=name, host="h.lab.internal", probes=[GenericProbeConfig(kind="http", url=u) for u in urls])

    cfg = ClawOpsConfig(generic_targets=[
        target("plug", "http://plug.lab.internal/status", "http://plug.lab.internal/health", "http://plug.lab.internal/status"),
        target("public", "https://www.example.com/"),
        target("query", "http://q.lab.internal/cm?cmnd=status"),
        target("glob", "http://g.lab.internal/**"),
        target("dots", "http://d.lab.internal/a/../relay"),
    ])
    for lockdown in (False, True):
        rendered = render_policy_yaml(cfg, lockdown=lockdown)
        doc = yaml.safe_load(rendered)
        assert [k for k in doc["network_policies"] if k.startswith("generic_")] == ["generic_0_plug"]
        (ep,) = doc["network_policies"]["generic_0_plug"]["endpoints"]
        assert ep["rules"] == [{"allow": {"method": "GET", "path": p}} for p in ("/status", "/health")]
        assert "/**" not in str(doc["network_policies"]["generic_0_plug"])
        for name in ("public", "query", "glob", "dots"):
            assert f"# WARNING: generic target {name}: no rule" in rendered
