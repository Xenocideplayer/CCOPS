"""Tests for multi-layer USB UPS discovery, typed edge cleanup, staged datacenter cleanup,
canary-first abort, and auto-scrubbed zero-PII demo bundle recording.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from clawops import cleanup, cli, gateway_discovery, local_policy, node_agent, usb_ups
from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.config import ClawOpsConfig, PolicyGatingConfig, RemoteNodeConfig, WorkstationTargetConfig
from clawops.gatekeeper import CommandSafetyGate, GatekeeperVerdict
from clawops.node_agent import NodeAgentPolicy, PackageInstallerRunner, create_node_agent_app


def _gate_says(monkeypatch: pytest.MonkeyPatch, answer: str, seen: list[str] | None = None) -> None:
    def evaluate(self, command, scope, **kw):
        if seen is not None:
            seen.append(command)
        return GatekeeperVerdict(command=command, scope=scope, verdict=answer, stage="deterministic_prefilter", reason="test",
                                 requires_human_approval=answer != "safe")

    monkeypatch.setattr(CommandSafetyGate, "evaluate", evaluate)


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
    try:
        sym.symlink_to(victim_file)
    except OSError:
        if os.name != "nt":
            raise
        pytest.skip("creating symlinks needs a privilege this Windows account does not have")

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


def test_node_agent_cleanup_endpoint_auth_allowlist_and_dry_run_default(monkeypatch: pytest.MonkeyPatch) -> None:
    # The host running the tests need not have journalctl (Windows, containers).
    defaults = cleanup.execute_local_cleanup_action.__kwdefaults__
    monkeypatch.setitem(defaults, "which_fn", lambda name: f"/usr/bin/{name}")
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


def test_datacenter_cleanup_preflight_gates_canary_abort_and_scrubbed_demo_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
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
    _gate_says(monkeypatch, "safe")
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


# --- the command gate decides before anything runs

def _fleet(*names: str, workstation: bool = False) -> ClawOpsConfig:
    return ClawOpsConfig(
        workstation=WorkstationTargetConfig(enabled=workstation, name="ctrl"),
        remote_nodes=[RemoteNodeConfig(name=n, url="http://node.example.com:18445", token_env="CLAWOPS_TEST_NODE_TOK") for n in names],
        gating=PolicyGatingConfig(allowlisted_mutable_targets=["ctrl", *names]),
    )


def _apply(cfg: ClawOpsConfig, handler, **kw) -> cleanup.DatacenterCleanupReport:
    with httpx.Client(base_url="http://node.example.com:18445", transport=httpx.MockTransport(handler)) as client:
        return cleanup.run_datacenter_cleanup(cfg, apply=True, approved=True, remote_client=client, **kw)


@pytest.mark.parametrize("answer", ["dangerous", "out_of_scope"])
def test_actions_the_gate_does_not_call_safe_are_never_executed_or_posted(monkeypatch: pytest.MonkeyPatch, answer: str) -> None:
    monkeypatch.setenv("CLAWOPS_TEST_NODE_TOK", "test-node-token-123456")
    _gate_says(monkeypatch, answer)
    requests: list[str] = []
    ran: list = []
    monkeypatch.setattr(cleanup, "execute_local_cleanup_action", lambda *a, **k: ran.append(a) or (True, 0, "", ""))

    def handler(req: httpx.Request) -> httpx.Response:
        requests.append(req.method)
        return httpx.Response(200, json={"status": "ok", "disk_root_pct": 50.0})

    rep = _apply(_fleet("a", workstation=True), handler)
    assert rep.mode == "apply"
    assert ran == [] and "POST" not in requests
    assert len(rep.targets) == 2
    for t in rep.targets:
        assert {a.status for a in t.actions} == {"blocked"} and len(t.actions) == 3
    assert rep.total_reclaimed_bytes == 0


def test_only_the_actions_the_gate_calls_safe_are_posted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLAWOPS_TEST_NODE_TOK", "test-node-token-123456")
    order: list[str] = []

    def evaluate(self, command, scope, **kw):
        order.append("gate")
        verdict = "safe" if command.startswith("journalctl") else "dangerous"
        return GatekeeperVerdict(command=command, scope=scope, verdict=verdict, stage="deterministic_prefilter", reason="test",
                                 requires_human_approval=verdict != "safe")

    monkeypatch.setattr(CommandSafetyGate, "evaluate", evaluate)
    posted: list[dict] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":
            order.append("post")
            posted.append(json.loads(req.content))
            return httpx.Response(200, json={"results": [{"action": "journal_vacuum", "status": "applied", "dry_run": False}]})
        return httpx.Response(200, json={"status": "ok", "disk_root_pct": 50.0})

    rep = _apply(_fleet("a"), handler)
    assert [p["actions"] for p in posted] == [["journal_vacuum"]]
    assert order.index("post") == len(order) - 1
    assert {a.action: a.status for a in rep.targets[0].actions} == {
        "journal_vacuum": "applied", "pkg_cache": "blocked", "tmp_prune": "blocked"}


def test_the_gate_judges_every_command_an_action_may_run(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    _gate_says(monkeypatch, "safe", seen)
    cleanup._gate_action(CommandSafetyGate(), "docker_dangling", "x", max_age_days=7, dry_run=False,
                         wan_state="primary_healthy", ups_on_battery=False, use_llm_gate=False)
    assert seen == ["docker image prune -f", "docker builder prune -f --filter=until=168h"]


# --- preflight fails closed

def test_preflight_blocks_on_every_unknown_state_and_names_it() -> None:
    good = {"wan_state": "primary_healthy", "ups_on_battery": False, "cluster_quorate": True}
    assert cleanup.evaluate_cleanup_preflight(**good).safe_to_mutate
    for change, word in (
        ({"wan_state": "unknown"}, "Dual-WAN state is unknown"),
        ({"wan_state": "degraded"}, "Dual-WAN is degraded"),
        ({"wan_state": "backup_failover"}, "backup WAN-2"),
        ({"ups_on_battery": None}, "UPS state is unknown"),
        ({"cluster_quorate": None}, "quorum is unknown"),
    ):
        res = cleanup.evaluate_cleanup_preflight(**{**good, **change})
        assert not res.safe_to_mutate and len(res.blocked_reasons) == 1 and word in res.blocked_reasons[0]
    nothing_monitored = {"wan_monitored": False, "ups_monitored": False, "cluster_monitored": False}
    assert cleanup.evaluate_cleanup_preflight(**nothing_monitored).safe_to_mutate
    assert not cleanup.evaluate_cleanup_preflight(ups_on_battery=True, **nothing_monitored).safe_to_mutate


def _cli_config(tmp_path: Path) -> Path:
    path = tmp_path / "c.yaml"
    path.write_text(
        "workstation: {enabled: true, name: ctrl}\n"
        "unifi: {name: gw, url: 'https://gw.example.com'}\n"
        "ups: {enabled: true}\n"
        "proxmox_targets:\n  - {name: pve, url: 'https://pve.example.com:8006', node: pve}\n"
        "gating: {allowlisted_mutable_targets: [ctrl]}\n"
        f"storage: {{data_dir: '{(tmp_path / 'data').as_posix()}'}}\n", encoding="utf-8")
    return path


def _probes(monkeypatch: pytest.MonkeyPatch, *, wan="primary_healthy", ups=(HealthStatus.HEALTHY, False), quorate=True, standalone=False) -> list[tuple]:
    from clawops.adapters.storage_power import UpsAdapter

    def answer(value):
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setenv("PROXMOX_TOKEN_ID", "ro@pve!test")
    monkeypatch.setenv("PROXMOX_TOKEN_SECRET", "fake-secret-for-test")
    monkeypatch.setattr(cli.UnifiAdapter, "poll", lambda self: TargetHealth(
        target_id="gw", source="unifi", status=HealthStatus.HEALTHY, summary="", metrics={"wan_state": answer(wan)}))
    monkeypatch.setattr(UpsAdapter, "poll", lambda self: TargetHealth(
        target_id="ups", source="ups", status=answer(ups)[0], summary="", metrics={"on_battery": ups[1]}))
    monkeypatch.setattr(gateway_discovery, "query_proxmox_cluster_topology", lambda url, *a, **k: gateway_discovery.ProxmoxClusterTopology(
        seed_url=url, quorate=answer(quorate), standalone=standalone))
    ran: list[tuple] = []
    monkeypatch.setattr(cleanup, "execute_local_cleanup_action",
                        lambda act, *, dry_run, **k: ran.append((act, dry_run)) or (True, 0, "", ""))
    recorded: list[tuple] = []
    monkeypatch.setattr(cli.StateStore, "record_action", lambda self, *a: recorded.append(a) or 1)
    monkeypatch.setattr(cli, "_test_recorded", recorded, raising=False)
    _gate_says(monkeypatch, "safe")
    return ran


def _run_cli(tmp_path: Path, *args: str):
    return CliRunner().invoke(cli.main, ["--config", str(_cli_config(tmp_path)), "cleanup", "--no-llm", *args])


@pytest.mark.parametrize(("probes", "word"), [
    ({"wan": RuntimeError("down")}, "Dual-WAN state is unknown"),
    ({"wan": "unknown"}, "Dual-WAN state is unknown"),
    ({"wan": "backup_failover"}, "backup WAN-2"),
    ({"ups": RuntimeError("down")}, "UPS state is unknown"),
    ({"ups": (HealthStatus.UNKNOWN, False)}, "UPS state is unknown"),
    ({"ups": (HealthStatus.DEGRADED, True)}, "on battery"),
    ({"quorate": RuntimeError("down")}, "quorum is unknown"),
    ({"quorate": None}, "quorum is unknown"),
])
def test_cli_cleanup_never_applies_when_a_probe_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, probes: dict, word: str) -> None:
    ran = _probes(monkeypatch, **probes)
    res = _run_cli(tmp_path, "--apply", "--approve")
    assert res.exit_code == 0, res.output
    assert ran and all(dry for _, dry in ran)
    assert "mode=dry_run" in res.output and word in res.output


@pytest.mark.parametrize("probes", [{}, {"quorate": None, "standalone": True}])
def test_cli_cleanup_applies_when_every_probe_is_good(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, probes: dict) -> None:
    ran = _probes(monkeypatch, **probes)
    res = _run_cli(tmp_path, "--apply", "--approve")
    assert res.exit_code == 0 and "mode=apply" in res.output, res.output
    assert ran and not any(dry for _, dry in ran)


@pytest.mark.parametrize("broken", ["record_bundle", "run_datacenter_cleanup"])
def test_cli_cleanup_is_audited_even_when_it_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, broken: str) -> None:
    _probes(monkeypatch)

    def fail(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(cleanup, broken, fail)
    res = _run_cli(tmp_path, "--apply", "--approve", "--record-dir", str(tmp_path / "out"))
    assert res.exit_code != 0
    ((_, kind, outcome, details),) = cli._test_recorded
    assert (kind, outcome) == ("cleanup", "apply" if broken == "record_bundle" else "failed")
    assert details["requested_apply"] is True


# --- canary success is judged against the state before

@pytest.mark.parametrize(("before", "after", "second_runs"), [
    (("degraded", 95.0), ("degraded", 92.0), True),
    (("degraded", 95.0), ("degraded", 95.0), True),
    (("degraded", 95.0), ("degraded", 96.0), False),
    (("ok", 80.0), ("degraded", 91.0), False),
    (("ok", 80.0), ("ok", 79.0), True),
])
def test_canary_is_judged_by_regression_not_absolute_health(
    monkeypatch: pytest.MonkeyPatch, before: tuple, after: tuple, second_runs: bool
) -> None:
    monkeypatch.setenv("CLAWOPS_TEST_NODE_TOK", "test-node-token-123456")
    _gate_says(monkeypatch, "safe")
    posts: list[int] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":
            posts.append(1)
            return httpx.Response(200, json={"results": [{"action": "tmp_prune", "status": "applied", "dry_run": False}]})
        status, pct = after if posts else before
        return httpx.Response(200, json={"status": status, "disk_root_pct": pct})

    rep = _apply(_fleet("a", "b"), handler, actions=["tmp_prune"])
    assert rep.targets[0].healthy_after is second_runs
    assert rep.targets[0].disk_pct_after == after[1]
    assert len(posts) == (2 if second_runs else 1)


# --- report numbers

def test_journal_numbers_and_the_single_age_limit() -> None:
    cmds: list[list[str]] = []

    def run(cmd: list[str]) -> tuple[int, str]:
        cmds.append(cmd)
        if "--disk-usage" in cmd:
            return 0, "Archived and active journals take up 3.0G in the file system."
        return 0, "Vacuuming done, freed 0B of archived journals.\nVacuuming done, freed 1.5G of archived journals.\nfreed 512.0M"

    def go(dry: bool):
        return cleanup.execute_local_cleanup_action("journal_vacuum", dry_run=dry, max_age_days=14, run_fn=run, which_fn=lambda n: n)

    ok, size, _, detail = go(True)
    assert ok and size == 0 and "3.0G" in detail and "not measured" in detail
    ok, size, _, detail = go(False)
    assert ok and size == 2 * 1024**3 and "older than 14d" in detail
    assert cmds[1] == ["journalctl", "--vacuum-time=14d"]


# --- recorder scrubbing

@pytest.mark.parametrize(("text", "secret"), [
    ("reached 198.51.100.7: ok", "198.51.100.7"),
    ("via 203.0.113.9/32.", "203.0.113.9"),
    ("from 2001:db8:1:2:3:4:5:6 port 1", "2001:db8:1:2:3:4:5:6"),
    ("connect 2001:db8::1: refused", "2001:db8::1"),
    ("addr:2001:db8::1", "2001:db8::1"),
    ("nic aabbccddee0f up", "aabbccddee0f"),  # privacy-ok
    ("nic AABBCCDDEE0F up", "AABBCCDDEE0F"),  # privacy-ok
    ("serial CN7016345 found", "CN7016345"),  # privacy-ok
    ("Serial Number is CN7016345", "CN7016345"),  # privacy-ok
    ("service tag AB12CD3", "AB12CD3"),  # privacy-ok
    ("sn CN7016345", "CN7016345"),  # privacy-ok
    ("host web1.example.com down", "web1.example.com"),
    ("host nas.local.", "nas.local"),
    ("ssh pve1.lab.lan", "pve1.lab.lan"),
    ("db.corp.internal:5432", "db.corp.internal"),
    ("vps.tail1234.ts.net", "vps.tail1234.ts.net"),
])
def test_recorder_redacts_and_verifier_catches(text: str, secret: str) -> None:
    assert cleanup.verify_scrubbed_text(text) != []
    clean = cleanup._redact_for_export(text)
    assert secret.lower() not in clean.lower()
    assert cleanup.verify_scrubbed_text(clean) == []


def test_recorder_leaves_ordinary_text_alone() -> None:
    text = '{"ts": "2026-01-02T03:04:05.123456+00:00", "detail": "serial console ok, 12.5 MiB, clawops.scrubber, cleanup-report.md"}'
    assert cleanup._redact_for_export(text) == text
    assert cleanup.verify_scrubbed_text(text) == []


def test_recorded_bundle_is_anonymized_by_default(tmp_path: Path) -> None:
    def files(name: str, **kw) -> str:
        cleanup.run_datacenter_cleanup(_fleet(workstation=True), actions=["tmp_prune"], record_dir=tmp_path / name, **kw)
        return "".join(p.read_text(encoding="utf-8") for p in (tmp_path / name).iterdir())

    assert "`ctrl`" not in files("default") and "workstation-01" in files("default")
    assert "`ctrl`" in files("named", anonymize_hosts=False)
    assert "--no-anonymize-hosts" in CliRunner().invoke(cli.main, ["cleanup", "--help"]).output


# --- the node accepts deletions only when its owner opted in

def test_node_accepts_no_cleanup_action_unless_the_variable_lists_it(monkeypatch: pytest.MonkeyPatch) -> None:
    token = "test-node-token-123456"  # privacy-ok
    apps: list = []
    monkeypatch.setattr(node_agent.uvicorn, "run", lambda app, **k: apps.append(app))
    monkeypatch.setattr(node_agent, "execute_local_cleanup_action", lambda *a, **k: (True, 0, "", ""))
    monkeypatch.setenv("CLAWOPS_NODE_TOKEN", token)
    for name in ("CLAWOPS_NODE_BIND", "CLAWOPS_NODE_MAINTENANCE_TOKEN", "CLAWOPS_NODE_CLEANUP_ACTIONS"):
        monkeypatch.delenv(name, raising=False)

    def status(action: str) -> int:
        node_agent.main()
        return TestClient(apps[-1]).post("/v1/maintenance/cleanup", headers={"Authorization": f"Bearer {token}"},
                                         json={"actions": [action]}).status_code

    assert NodeAgentPolicy().allowlisted_cleanups == set()
    assert [status(a) for a in cleanup.ALLOWED_CLEANUP_ACTIONS] == [403] * 4
    monkeypatch.setenv("CLAWOPS_NODE_CLEANUP_ACTIONS", "pkg_cache")
    assert status("pkg_cache") == 200 and status("tmp_prune") == 403
    monkeypatch.setenv("CLAWOPS_NODE_CLEANUP_ACTIONS", "rm_everything")
    with pytest.raises(SystemExit, match="CLAWOPS_NODE_CLEANUP_ACTIONS"):
        node_agent.main()


@pytest.mark.parametrize(("items", "standalone"), [
    ([{"type": "node", "name": "pve", "online": 1}], True),
    ([{"type": "cluster", "name": "lab"}, {"type": "node", "name": "pve", "online": 1}], False),
    ([{"type": "node", "name": "a"}, {"type": "node", "name": "b"}], False),
    ([], False),
])
def test_only_a_lone_node_without_a_cluster_entry_counts_as_standalone(items: list, standalone: bool) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": items if req.url.path.endswith("/cluster/status") else []})

    with httpx.Client(base_url="https://pve.example.com:8006", transport=httpx.MockTransport(handler)) as c:
        topo = gateway_discovery.query_proxmox_cluster_topology(
            "https://pve.example.com:8006", "ro@pve!t", "sec", client=c, include_local_arp=False)
    assert topo.standalone is standalone and topo.quorate is None
