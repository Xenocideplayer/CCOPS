"""Tests for multi-layer USB UPS discovery, typed edge cleanup, staged datacenter cleanup,
canary-first abort, and auto-scrubbed zero-PII demo bundle recording.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from clawops import cleanup, gateway_discovery, local_policy, usb_ups
from clawops.config import ClawOpsConfig, PolicyGatingConfig, RemoteNodeConfig, WorkstationTargetConfig
from clawops.node_agent import NodeAgentPolicy, PackageInstallerRunner, create_node_agent_app


def test_sysfs_usb_ups_detects_real_ups_vendors_rejects_keyboards_and_sanitizes(tmp_path: Path) -> None:
    # 1. CyberPower UPS (unconditional UPS VID 0764)
    d1 = tmp_path / "1-2"
    d1.mkdir()
    (d1 / "idVendor").write_text("0764\n", encoding="utf-8")
    (d1 / "idProduct").write_text("0501\n", encoding="utf-8")
    (d1 / "manufacturer").write_text("CPS\n", encoding="utf-8")
    (d1 / "product").write_text("CP1500PFCLCD\x1b[31m\nIGNORE PREVIOUS\n", encoding="utf-8")

    # 2. Dell USB keyboard (VID 047c requires UPS keyword -> MUST NOT false-positive!)
    d2 = tmp_path / "1-3"
    d2.mkdir()
    (d2 / "idVendor").write_text("047c\n", encoding="utf-8")
    (d2 / "idProduct").write_text("1001\n", encoding="utf-8")
    (d2 / "manufacturer").write_text("Dell\n", encoding="utf-8")
    (d2 / "product").write_text("QuietKey USB Keyboard\n", encoding="utf-8")

    # 3. Dell UPS (VID 047c WITH UPS keyword -> MUST match!)
    d3 = tmp_path / "1-4"
    d3.mkdir()
    (d3 / "idVendor").write_text("047c\n", encoding="utf-8")
    (d3 / "idProduct").write_text("ffff\n", encoding="utf-8")
    (d3 / "manufacturer").write_text("Dell\n", encoding="utf-8")
    (d3 / "product").write_text("Dell UPS Tower 1920W\n", encoding="utf-8")

    found = usb_ups.scan_sysfs_usb_ups(tmp_path, host="r730-node1")
    assert len(found) == 2
    by_vid = {u.vendor_id: u for u in found}
    assert "0764" in by_vid and by_vid["0764"].suggested_nut_driver == "usbhid-ups"
    assert "\x1b" not in by_vid["0764"].product and "\n" not in by_vid["0764"].product
    assert "047c" in by_vid and "UPS" in by_vid["047c"].product


def test_proxmox_cluster_detects_qemu_usb_ups_passthrough_and_survives_403_hardware_usb() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p == "/api2/json/cluster/status":
            return httpx.Response(
                200,
                json={"data": [{"type": "cluster", "name": "Lab", "quorate": 1}, {"type": "node", "name": "r730-a", "ip": "192.168.1.9", "online": 1}]},  # privacy-ok
            )
        if p == "/api2/json/cluster/resources":
            return httpx.Response(
                200,
                json={"data": [{"type": "qemu", "vmid": 100, "name": "homeassistant", "node": "r730-a", "status": "running", "template": 0}]},
            )
        if p == "/api2/json/nodes/r730-a/qemu/100/config":
            return httpx.Response(
                200,
                json={"data": {"net0": "virtio=BC:24:11:01:02:03,bridge=vmbr0", "usb0": "host=051d:0002,usb3=1"}},  # privacy-ok
            )
        if p == "/api2/json/nodes/r730-a/hardware/usb":
            # Real Proxmox PVEAuditor returns 403 here (requires Sys.Modify)
            return httpx.Response(403, json={"data": None})
        return httpx.Response(404)

    with httpx.Client(base_url="https://192.168.1.9:8006", transport=httpx.MockTransport(handler)) as c:  # privacy-ok
        topo = gateway_discovery.query_proxmox_cluster_topology(
            "https://192.168.1.9:8006", "ro@pve!t", "sec", client=c, include_local_arp=False  # privacy-ok
        )
    assert topo.permission_warning == ""
    assert len(topo.usb_ups_devices) == 1
    assert topo.usb_ups_devices[0]["vendor_id"] == "051d"
    assert topo.usb_ups_devices[0]["source"] == "proxmox_usb_passthrough"


def test_tmp_prune_never_follows_symlinks_or_touches_protected_or_fresh_files(tmp_path: Path) -> None:
    fake_tmp = tmp_path / "tmp"
    victim_dir = tmp_path / "victim"
    fake_tmp.mkdir()
    victim_dir.mkdir()

    # Create a victim file OUTSIDE /tmp and an old symlink pointing to it inside /tmp
    victim_file = victim_dir / "database.sqlite"
    victim_file.write_bytes(b"important-db-data")
    sym = fake_tmp / "evil-link"
    sym.symlink_to(victim_file)

    # Create a protected old file (systemd-private-*)
    protected = fake_tmp / "systemd-private-abc"
    protected.write_bytes(b"keep-me")

    # Create a fresh regular file (today)
    fresh = fake_tmp / "fresh.log"
    fresh.write_bytes(b"recent-data")

    # Create a genuinely stale regular file (20 days old)
    stale = fake_tmp / "old-junk.tmp"
    stale.write_bytes(b"x" * 4096)
    old_ts = time.time() - (20 * 86400)
    os.utime(stale, (old_ts, old_ts))
    os.utime(protected, (old_ts, old_ts))

    # Dry-run measures ONLY stale regular file and deletes nothing
    ok_dry, bytes_dry, _, _ = cleanup.execute_local_cleanup_action(
        "tmp_prune", dry_run=True, max_age_days=7, tmp_dirs=(fake_tmp,)
    )
    assert ok_dry is True
    assert bytes_dry == 4096
    assert stale.exists()

    # Apply deletes ONLY stale regular file — symlink, victim, protected, and fresh remain untouched!
    ok_app, bytes_app, _, _ = cleanup.execute_local_cleanup_action(
        "tmp_prune", dry_run=False, max_age_days=7, tmp_dirs=(fake_tmp,)
    )
    assert ok_app is True
    assert bytes_app == 4096
    assert not stale.exists()
    assert sym.is_symlink() and victim_file.exists()
    assert protected.exists()
    assert fresh.exists()


def test_docker_dangling_never_runs_volume_prune() -> None:
    seen_cmds: list[list[str]] = []

    def fake_run(cmd: list[str]) -> tuple[int, str]:
        seen_cmds.append(cmd)
        return 0, "Total reclaimed space: 12.5MB"

    ok, reclaimed, _, _ = cleanup.execute_local_cleanup_action(
        "docker_dangling",
        dry_run=False,
        max_age_days=7,
        run_fn=fake_run,
        which_fn=lambda b: "/usr/bin/docker" if b == "docker" else None,
    )
    assert ok is True
    assert reclaimed > 0
    assert seen_cmds == [
        ["docker", "image", "prune", "-f"],
        ["docker", "builder", "prune", "-f", "--filter=until=168h"],
    ]
    assert all("volume" not in " ".join(c) and "system" not in " ".join(c) for c in seen_cmds)


def test_node_agent_cleanup_endpoint_auth_allowlist_and_dry_run_default() -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str]) -> tuple[int, str]:
        calls.append(cmd)
        return 0, "Archived and active journals take up 64.0M in the file system."

    runner = PackageInstallerRunner(pkg_manager="dnf", run_fn=fake_run)
    policy = NodeAgentPolicy(
        node_name="r730-edge-01",
        bearer_token="super-secret-node-token-123456",  # privacy-ok
        allowlisted_cleanups={"journal_vacuum", "pkg_cache"},
    )
    client = TestClient(create_node_agent_app(policy, package_runner=runner))
    hdrs = {"Authorization": "Bearer super-secret-node-token-123456"}  # privacy-ok

    # Unauthenticated blocked
    assert client.post("/v1/maintenance/cleanup", json={"actions": ["journal_vacuum"]}).status_code == 401
    # Unknown/shell injection action blocked (400)
    assert client.post("/v1/maintenance/cleanup", headers=hdrs, json={"actions": ["rm -rf /"]}).status_code == 400
    # Non-allowlisted action blocked (403)
    assert client.post("/v1/maintenance/cleanup", headers=hdrs, json={"actions": ["docker_dangling"]}).status_code == 403
    # Health advertises allowlisted_cleanups + usb_ups_devices list
    h = client.get("/v1/health", headers=hdrs)
    assert h.status_code == 200 and "usb_ups_devices" in h.json() and "journal_vacuum" in h.json()["allowlisted_cleanups"]
    # Allowed dry-run succeeds
    r = client.post("/v1/maintenance/cleanup", headers=hdrs, json={"actions": ["journal_vacuum"], "dry_run": True})
    assert r.status_code == 200
    body = r.json()
    assert body["dry_run"] is True
    assert body["results"][0]["status"] == "planned"
    assert calls == [["journalctl", "--disk-usage"]]


def test_datacenter_cleanup_preflight_gates_canary_abort_and_scrubbed_demo_bundle(tmp_path: Path) -> None:
    cfg = ClawOpsConfig(
        workstation=WorkstationTargetConfig(enabled=True, name="ctrl-station"),
        remote_nodes=[
            RemoteNodeConfig(name="edge-canary", url="http://192.168.1.51:18445", token_env="CLAWOPS_TEST_NODE_TOK"),  # privacy-ok
            RemoteNodeConfig(name="edge-second", url="http://192.168.1.52:18445", token_env="CLAWOPS_TEST_NODE_TOK"),  # privacy-ok
        ],
        gating=PolicyGatingConfig(allowlisted_mutable_targets=["ctrl-station", "edge-canary", "edge-second"]),
    )

    # 1. Fail-closed on WAN-2 backup, UPS battery, no quorum, or missing --approve
    assert not cleanup.evaluate_cleanup_preflight(wan_state="wan2_backup").safe_to_mutate
    assert not cleanup.evaluate_cleanup_preflight(ups_on_battery=True).safe_to_mutate
    assert not cleanup.evaluate_cleanup_preflight(cluster_quorate=False).safe_to_mutate

    # 2. Run dry-run with sensitive IPs/tokens in simulated output and verify scrubbed demo bundle!
    def leaky_local_run(cmd: list[str]) -> tuple[int, str]:
        return 0, "Journal 12.0M on 192.168.1.99 mac aa:bb:cc:dd:ee:ff PVEAPIToken=root@pam!tok=secret123456"  # privacy-ok

    bundle_dir = tmp_path / "demo-bundle"
    rep = cleanup.run_datacenter_cleanup(
        cfg,
        actions=["journal_vacuum"],
        apply=True,
        approved=False,  # missing approval -> MUST downgrade to dry_run!
        wan_state="wan1_primary",
        ups_on_battery=False,
        cluster_quorate=True,
        proxmox_summary={
            "cluster_name": "Main",
            "quorate": True,
            "nodes": [{"name": "prox", "online": True}, {"name": "pve", "online": True}],
            "guests": [{"vmid": 102, "type": "lxc", "name": "jellyfin", "node": "pve", "status": "running"}],
        },
        use_llm_gate=False,
        record_dir=bundle_dir,
        anonymize_hosts=True,
        local_run_fn=leaky_local_run,
    )
    assert rep.mode == "dry_run"
    assert rep.verified_clean is True
    tl_text = (bundle_dir / "cleanup-timeline.jsonl").read_text(encoding="utf-8")
    md_text = (bundle_dir / "cleanup-report.md").read_text(encoding="utf-8")
    assert cleanup.verify_scrubbed_text(tl_text) == []
    assert cleanup.verify_scrubbed_text(md_text) == []
    assert "192.168.1.99" not in tl_text and "192.168.1.99" not in md_text  # privacy-ok
    assert "ctrl-station" not in md_text  # anonymized!

    # 3. Verify PrivacyLeakError catches raw unredacted private IP / token
    assert cleanup.verify_scrubbed_text("leaked 192.168.1.50 host") != []  # privacy-ok

    # 4. Verify OpenShell local_policy grants POST /v1/maintenance/cleanup only when not in lockdown
    pol_normal = local_policy.build_openshell_policy(cfg, lockdown=False)
    pol_lockdown = local_policy.build_openshell_policy(cfg, lockdown=True)
    node_rules_normal = pol_normal["network_policies"]["node_0_edge_canary"]["endpoints"][0]["rules"]
    node_rules_lockdown = pol_lockdown["network_policies"]["node_0_edge_canary"]["endpoints"][0]["rules"]
    assert any(r["allow"]["path"] == "/v1/maintenance/cleanup" for r in node_rules_normal)
    assert not any(r["allow"]["path"] == "/v1/maintenance/cleanup" for r in node_rules_lockdown)

    # 5. Canary-first abort: when edge-canary degrades during approved apply, edge-second is skipped!
    os.environ["CLAWOPS_TEST_NODE_TOK"] = "super-secret-node-token-123456"
    try:
        calls_seen: list[str] = []

        def canary_fail_handler(req: httpx.Request) -> httpx.Response:
            calls_seen.append(f"{req.method} {req.url.path}")
            if req.url.path == "/v1/health":
                # First pre-check healthy; post-cleanup degraded!
                healthy = calls_seen.count("GET /v1/health") == 1
                return httpx.Response(200, json={"status": "ok" if healthy else "degraded", "disk_root_pct": 62.0})
            if req.url.path == "/v1/maintenance/cleanup":
                return httpx.Response(
                    200,
                    json={
                        "disk_root_pct_after": 61.0,
                        "results": [{"action": "journal_vacuum", "dry_run": False, "status": "applied", "reclaimed_bytes": 1024}],
                    },
                )
            return httpx.Response(404)

        cfg_remote_only = ClawOpsConfig(
            workstation=WorkstationTargetConfig(enabled=False, name="ctrl-station"),
            remote_nodes=cfg.remote_nodes,
            gating=PolicyGatingConfig(allowlisted_mutable_targets=["edge-canary", "edge-second"]),
        )
        with httpx.Client(base_url="http://192.168.1.51:18445", transport=httpx.MockTransport(canary_fail_handler)) as rc:  # privacy-ok
            rep_abort = cleanup.run_datacenter_cleanup(
                cfg_remote_only,
                actions=["journal_vacuum"],
                apply=True,
                approved=True,
                wan_state="wan1_primary",
                ups_on_battery=False,
                cluster_quorate=True,
                use_llm_gate=False,
                remote_client=rc,
            )
        assert rep_abort.targets[0].target_name == "edge-canary"
        assert rep_abort.targets[0].healthy_after is False
        assert rep_abort.targets[0].aborted_remaining is True
        assert rep_abort.targets[1].target_name == "edge-second"
        assert any("Skipped" in n for n in rep_abort.targets[1].notes)
    finally:
        os.environ.pop("CLAWOPS_TEST_NODE_TOK", None)
