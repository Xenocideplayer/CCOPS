"""Run explicitly with pytest openclaw/test_operator.py alongside the security core."""
import json
import sqlite3
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from clawops import cli, tui
from clawops.config import ClawOpsConfig
from clawops.store import StateStore


@pytest.fixture
def mock_lab(tmp_path, monkeypatch):
    config = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    monkeypatch.setattr(cli, "load_config", lambda _: config)
    store = StateStore(tmp_path)
    return config, store


def invoke(*args, code=0, **kwargs):
    result = CliRunner().invoke(cli.main, list(args), catch_exceptions=False, **kwargs)
    assert result.exit_code == code, result.output
    return result.output


@pytest.mark.parametrize(("args", "stdin", "code"), [
    (("--json", "update nodes 1-8"), None, 0),
    (("--json", "update nodes 9"), None, 1),
    ((), "disk\ncheck node 1\nquit\n", 0),
    ((), "", 0),
])
def test_demo_closes_database_before_cleanup(monkeypatch, args, stdin, code):
    # Keep real handles alive so garbage collection cannot hide an open database
    # on platforms that allow removing an open SQLite file.
    connect = sqlite3.connect
    handles = []
    directories = set()

    def track(path, *args, **kwargs):
        db = connect(path, *args, **kwargs)
        directories.add(Path(path).parent)
        handles.append(db)
        return db

    monkeypatch.setattr(sqlite3, "connect", track)
    try:
        output = invoke("chat", "--demo", *args, input=stdin, code=code)
        if stdin:
            assert "Failed disks 1" in output
        assert handles
        for db in handles:
            with pytest.raises(sqlite3.ProgrammingError):
                db.execute("SELECT 1")
        assert all(not directory.exists() for directory in directories)
    finally:
        for db in handles:
            db.close()


def test_demo_is_offline_and_isolated(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Demo unexpectedly used a live service or host config")

    for name in ("load_config", "CollectorEngine", "UpdateStateMachine", "CommandSafetyGate",
                 "ProxmoxAdapter", "UnifiAdapter", "AtomicSelfUpdater"):
        monkeypatch.setattr(cli, name, forbidden)
    monkeypatch.setattr(tui, "CollectorEngine", forbidden)
    result = json.loads(invoke("chat", "--demo", "--json", "update nodes 1-8"))
    assert "OFFLINE DEMO" in result["title"]
    assert result["groups"] == {"review only": [1, 2, 3, 5, 6, 8], "read-only": [4], "critical": [7]}
    assert "No updates queued" in result["lines"][-1]


def test_normalize_ranges():
    result = json.loads(invoke("chat", "--demo", "--json", "CHECK", "nodes", "2–4, 1,3,7"))
    assert result["groups"] == {"healthy": [1, 2, 3, 4], "critical": [7]}


@pytest.mark.parametrize("request_text", [
    "update", "update nodes 0", "update nodes 2-9", "update nodes 2-1", "update nodes 1,",
    "update nodes 1,unrecognized", "approve", "quit now", "x" * 161,
])
def test_reject_entire_bad_request(request_text):
    output = invoke("chat", "--demo", "--json", request_text, code=1)
    assert "Error" in output and "review only" not in output and "unrecognized" not in output


def test_toggles_and_recovery():
    result = invoke("chat", "--demo", input=(
        "ups\nwan\nupdate nodes 1-8\nwan\nups\nupdate nodes 1 through 2\nreview\nquit\n"
    ))
    assert "Site hold — WAN2, power battery" in result
    assert "Review only  ·  1, 2" in result and "No approval through chat" in result
    assert "rolled_back" in result and "deferred" in result and "CRITICAL" in result


def test_missing_stale_conflicting_or_flagged_readings(mock_lab, monkeypatch):
    config, store = mock_lab
    def groups():
        fleet = tui.Fleet.read(config, store)
        return tui.answer(config, store, fleet, "update all")["groups"]

    store.record_snapshot("canary-app", "proxmox", "healthy", "sample", {})
    assert groups() == {"site hold": [1]}
    store.record_snapshot("wan", "unifi", "healthy", "", {"metrics": {"wan_state": "primary_healthy", "active_wan": "WAN1", "wan1_up": True}})
    store.record_snapshot("ups", "ups", "healthy", "", {"metrics": {"status": "OL"}})
    store.record_snapshot("other", "proxmox", "healthy", "", {})
    assert groups() == {"review only": [1], "outside allowlist": [2]}
    store.record_snapshot("second", "ups", "healthy", "", {"metrics": {"status": "OB"}})
    assert groups()["site hold"] == [1]
    store.record_snapshot("canary-app", "proxmox", "healthy", "", {"injection_detected": True})
    assert groups()["security alert"] == [1]
    now = tui.time.time()
    monkeypatch.setattr(tui.time, "time", lambda: now + 3 * config.poll_interval_seconds + 1)
    assert groups() == {"stale": [1, 2]}
    expired = tui.Fleet.read(config, store)
    assert expired.power == "unknown"  # multiple UPS sources
    assert expired.wan == "stale"  # a single expired reading
    assert expired.holds() == ["uplink stale", "power unknown"]


def test_chat_has_no_poll_and_no_telemetry_in_card(mock_lab, monkeypatch):
    _, store = mock_lab
    monkeypatch.setattr(cli, "CollectorEngine", lambda *args: pytest.fail("unexpected poll"))
    store.record_snapshot("private-host", "proxmox", "healthy", "local-only", {})
    before = store.events_path.read_bytes()
    output = invoke("chat", "--discord-preview", "update nodes 1")
    card = json.loads(output)
    assert card["allowed_mentions"] == {"parse": []}
    assert "private-host" not in output and "local-only" not in output
    assert "Unsent preview" in output and "components" not in card
    assert store.events_path.read_bytes() == before


def test_renumbered_fleet_requires_new_request(mock_lab, monkeypatch):
    _, store = mock_lab
    store.record_snapshot("second", "proxmox", "healthy", "", {})
    def prompt(*args, **kwargs):
        if len(store.latest_snapshots()) == 1:
            store.record_snapshot("first", "proxmox", "healthy", "", {})
            return "update node 1"
        return "quit"
    monkeypatch.setattr(cli.click, "prompt", prompt)
    output = invoke("chat")
    assert "Fleet changed" in output and "Update preview" not in output


def test_gate_verdict_and_maintenance_history(mock_lab):
    _, store = mock_lab
    invoke("gate", "uptime", "--no-llm", "--scope", "sample-scope")
    saved, = store.recent_actions()
    assert saved["outcome"] == "safe" and saved["details"] == {"stage": "deterministic_prefilter"}
    assert "sample-scope" not in store.events_path.read_text()
    assert "uptime" not in store.events_path.read_text()
    invoke("gate", "apt upgrade", "--scope", "maintenance", "--no-llm", "--wan2", code=2)
    store.record_action("internal", "canary_update", "refused", {"reason": "private"})
    store.record_action("internal", "canary_rollback", "restored", {})
    store.record_action("internal", "other", "unexpected", {})
    payload = json.loads(invoke("status", "--json", "--no-poll"))
    assert [d["outcome"] for d in payload["decisions"]] == [
        "restored", "refused", "out_of_scope", "safe"
    ]
    card = invoke("chat", "--discord-preview", "review")
    assert "out_of_scope" in card and "apt upgrade" not in card and "private" not in card
    history = invoke("chat", "--json", "history")
    assert "refused" in history and "private" not in history and "internal" not in history


def test_dashboard_withholds_flagged_incident(mock_lab):
    _, store = mock_lab
    store.record_incident("sample", "critical", "security", "sample", "sensitive",
                          {"root_cause_hypothesis": "sensitive"}, injection_detected=True)
    output = invoke("status", "--no-poll")
    assert "withheld" in output and "sensitive" not in output


@pytest.mark.parametrize("filename,skills,policy", [
    ("openclaw.json5", "./openclaw/skills", "./openshell/policy.yaml"),
    ("openclaw.simulator.json5", "./openclaw/simulator", "./openclaw/simulator-policy.yaml"),
])
def test_template_defaults(filename, skills, policy):
    cfg = json.loads(Path(__file__).with_name(filename).read_text())
    assert cfg["skills"]["load"]["extraDirs"] == [skills]
    assert cfg["channels"]["discord"]["enabled"] is False
    assert cfg["agents"]["defaults"]["sandbox"]["workspaceAccess"] == "none"
    assert cfg["agents"]["defaults"]["sandbox"]["mode"] == "all"
    sandbox = cfg["plugins"]["entries"]["openshell"]["config"]
    assert sandbox["policy"] == policy
    assert sandbox["from"] == "localhost/clawops-sandbox:latest"
    assert cfg["agents"]["defaults"]["model"]["primary"] == "ollama/qwen2.5:14b"
    models = cfg["models"]["providers"]["ollama"]["models"]
    assert "qwen2.5:3b" in {model["id"] for model in models}


def test_simulator_isolation():
    root = Path(__file__).parent
    cfg = json.loads((root / "openclaw.simulator.json5").read_text())
    assert cfg["plugins"]["allow"] == ["openshell"]
    assert cfg["skills"]["allowBundled"] == []
    assert cfg["tools"]["exec"]["host"] == "sandbox"
    assert cfg["tools"]["elevated"]["enabled"] is False
    assert cfg["tools"]["allow"] == cfg["tools"]["sandbox"]["tools"]["allow"] == ["read", "exec"]
    assert cfg["agents"]["defaults"]["sandbox"]["backend"] == "openshell"
    assert cfg["agents"]["defaults"]["sandbox"]["scope"] == "session"
    plugin = cfg["plugins"]["entries"]["openshell"]["config"]
    assert plugin["autoProviders"] is False
    policy = yaml.safe_load((root.parent / plugin["policy"]).read_text())
    assert policy["landlock"]["compatibility"] == "hard_requirement"
    assert policy["network_policies"] == {}
    assert set(policy["filesystem_policy"]["read_write"]) == {"/sandbox", "/tmp", "/var/tmp"}


def test_stale_power_blocks_current_node(mock_lab, monkeypatch):
    config, store = mock_lab
    store.record_snapshot("ups", "ups", "healthy", "", {"metrics": {"status": "OL"}})
    now = tui.time.time()
    monkeypatch.setattr(tui.time, "time", lambda: now + 3 * config.poll_interval_seconds + 1)
    store.record_snapshot("wan", "unifi", "healthy", "", {"metrics": {"wan_state": "primary_healthy", "active_wan": "WAN1", "wan1_up": True}})
    store.record_snapshot("canary-app", "proxmox", "healthy", "", {})
    result = json.loads(invoke("chat", "--json", "update node 1"))
    assert "Site hold — power stale" in result["lines"]
    assert result["groups"] == {"site hold": [1]}


def test_inspection_and_inventory():
    mesh = json.loads(invoke("chat", "--demo", "--json", "Why is node 7 critical?"))
    assert "1 expired key" in mesh["lines"] and "1 offline peer" in mesh["lines"]
    assert mesh["details"] == ["5/6 peers online"]
    offline = json.loads(invoke("chat", "--demo", "--json", "show offline nodes"))
    assert offline["groups"] == {"mesh": [7]}
    pending = json.loads(invoke("chat", "--demo", "--json", "show pending updates"))
    assert pending["groups"] == {"pending": [1, 2, 3, 5, 6, 8]}
    assert "25 reported updates" in pending["lines"][0]
    assert "RAM 33%" in invoke("chat", "--demo", "check node 1")
    assert "3200 rpm" in invoke("chat", "--demo", "check node 4")
    assert "SSD endurance used 21%" in invoke("chat", "--demo", "show storage")


def test_question_uses_actual_status(mock_lab):
    _, store = mock_lab
    store.record_snapshot("sample", "proxmox", "healthy", "", {})
    result = invoke("chat", "why is node 1 critical?")
    assert "HEALTHY" in result and "CRITICAL" not in result
    invoke("chat", "why is node 2 critical?", code=1)


def test_unverified_not_offline_or_pending(mock_lab):
    _, store = mock_lab
    store.record_snapshot("a", "proxmox", "unknown", "", {"pending_updates": 99})
    store.record_snapshot("b", "headscale", "unknown", "", {"metrics": {"offline_count": 9}})
    store.record_snapshot("c", "proxmox", "healthy", "", {"pending_updates": True})
    pending = json.loads(invoke("chat", "--json", "show pending updates"))
    assert pending["groups"] == {"unverified": [1, 3]}
    offline = json.loads(invoke("chat", "--json", "show offline nodes"))
    assert offline["groups"] == {"unverified": [1, 2]}


def test_storage_parser_output_and_disk_hold(mock_lab):
    from clawops.adapters.storage_power import parse_perccli_json, parse_smartctl_json

    _, store = mock_lab
    raid = parse_perccli_json(json.dumps({"Controllers": [{"Response Data": {
        "VD LIST": [{"DG/VD": "private-volume", "State": "Dgrd"}],
        "PD LIST": [{"EID:Slt": "private-drive", "State": "Failed"}],
        "BBU_Info": [{"State": "Failed"}],
    }}]}))
    smart = parse_smartctl_json(json.dumps({
        "temperature": {"current": 44},
        "nvme_smart_health_information_log": {"percentage_used": 86, "media_errors": 2},
    }))
    for name, metrics in [("canary-app", raid), ("local-disk", smart)]:
        store.record_snapshot(name, "proxmox", "healthy", "private-summary", {"metrics": metrics})
    info = invoke("chat", "--json", "show storage")
    assert "Degraded RAID volumes 1" in info and "Controller battery alerts 1" in info
    assert "Media errors 2" in info and "SSD endurance used 86%" in info
    assert "private" not in info
    card = invoke("chat", "--discord-preview", "show storage")
    assert "private" not in card and "86%" not in card and "44" not in json.loads(card)["embeds"][0]["description"]
    assert json.loads(invoke("chat", "--json", "update all"))["groups"] == {"degraded": [1, 2]}


def test_power_parser_output_and_private_details(mock_lab):
    from clawops.adapters.storage_power import parse_upsc_output

    _, store = mock_lab
    ups = parse_upsc_output("ups.status: OB LB\nbattery.charge: 17\nbattery.runtime: 180")
    store.record_snapshot("private-ups", "ups", "degraded", "", {"metrics": ups})
    info = invoke("chat", "show power")
    assert "battery" in info and "17% charged" in info and "3 min estimated" in info
    card = invoke("chat", "--discord-preview", "show power")
    assert "battery" in card and "17%" not in card and "private-ups" not in card


def test_flagged_and_malformed_readings_are_withheld(mock_lab):
    _, store = mock_lab
    store.record_snapshot("a", "workstation", "healthy", "sensitive", {
        "injection_detected": True, "metrics": {"temp_c": 47}, "pending_updates": 92})
    store.record_snapshot("b", "workstation", "healthy", "", {
        "metrics": {"temp_c": "sensitive", "percentage_used": True, "max_temp_c": float("inf")}})
    for request in ("show storage", "check node 1", "check node 2", "show pending updates"):
        output = str(json.loads(invoke("chat", "--json", request)))
        assert all(word not in output for word in ("sensitive", "47°C", "92 pending", "inf°C", "True%"))
    assert "security alert" in invoke("chat", "--json", "update node 1")


def test_demo_card_interaction_and_recovery(mock_lab):
    output = invoke("chat", "--demo", input=(
        "disk\nupdate node 1\ndisk\nupdate node 1\ncard deny\nscope\ncard approve\nquit\n"
    ))
    assert "Degraded  ·  1" in output and "Review only  ·  1" in output
    assert "Denial preview" in output and "Approval unavailable" in output
    assert "out_of_scope" in output
    invoke("chat", "card approve", code=1)
    card = json.loads(invoke("chat", "--demo", "--discord-preview", "card deny"))
    assert card["embeds"][0]["color"] == 0xDF4949 and "components" not in card
    assert not mock_lab[1].recent_actions()


@pytest.mark.parametrize("metrics,expected", [
    ({"wan_state": "primary_healthy"}, "unknown"),
    ({"wan_state": "primary_healthy", "wan1_up": True, "active_wan": "WAN2"}, "WAN2"),
    ({"wan_state": "primary_healthy", "wan1_up": False, "active_wan": "WAN1"}, "unknown"),
])
def test_site_requires_positive_uplink_evidence(mock_lab, metrics, expected):
    config, store = mock_lab
    store.record_snapshot("wan", "unifi", "healthy", "", {"metrics": metrics})
    store.record_snapshot("ups", "ups", "healthy", "", {"metrics": {"status": "OL"}})
    store.record_snapshot("canary-app", "proxmox", "healthy", "", {})
    assert tui.Fleet.read(config, store).wan == expected
    assert json.loads(invoke("chat", "--json", "update all"))["groups"] == {"site hold": [1]}


@pytest.mark.parametrize("source,metrics", [
    ("headscale", {"online_nodes": 0, "total_nodes": 0, "expired_key_count": 0}),
    ("headscale", {"online_nodes": 3, "total_nodes": 1, "expired_key_count": 0}),
    ("idrac", {"max_temp_c": 0, "max_fan_rpm": 0, "power_watts": 0}),
    ("idrac", {}),
])
def test_empty_evidence_has_consistent_unknown_status(mock_lab, source, metrics):
    _, store = mock_lab
    store.record_snapshot("test", source, "healthy", "misleading", {"metrics": metrics})
    assert "UNKNOWN" in invoke("status", "--no-poll")
    assert "UNKNOWN" in invoke("chat", "check node 1")
    assert json.loads(invoke("chat", "--json", "update all"))["groups"] == {"unknown": [1]}


def test_endurance_reading_is_visible(mock_lab):
    _, store = mock_lab
    store.record_snapshot("canary-app", "workstation", "healthy", "", {"metrics": {"percentage_used": 100}})
    assert "SSD rated endurance reached" in invoke("chat", "show storage")
    assert "Degraded" in invoke("chat", "update node 1")


def test_missing_demo_and_recovery():
    output = invoke("chat", "--demo", input="missing\nupdate nodes 1-8\nmissing\nupdate nodes 1-8\nquit\n")
    assert "Unverified rows · 4, 7" in output and "Site hold — uplink unknown" in output
    assert "Unknown  ·  4, 7" in output and "Review only  ·  1, 2, 3, 5, 6, 8" in output


@pytest.mark.parametrize("status,metrics,expected", [
    ("healthy", {"ups_status": "OL CHRG"}, "mains"),
    ("degraded", {"ups_status": "OB DISCHRG"}, "battery"),
    ("critical", {"ups_status": "OB LB", "low_battery": True}, "low battery"),
    ("healthy", {"ups_status": "OL", "on_battery": True}, "battery"),
    ("healthy", {"ups_status": "OL", "status": "OB"}, "unknown"),
    ("healthy", {"ups_status": "OL ALARM"}, "unknown"),
    ("unknown", {"ups_status": "OL"}, "unknown"),
    ("healthy", {"ups_status": None, "status": "OL"}, "unknown"),
])
def test_collector_power_holds(mock_lab, status, metrics, expected):
    config, store = mock_lab
    store.record_snapshot("power", "ups", status, "", {"metrics": metrics})
    store.record_snapshot("wan", "unifi", "healthy", "", {"metrics": {
        "wan_state": "primary_healthy", "active_wan": "WAN1", "wan1_up": True}})
    fleet = tui.Fleet.read(config, store)
    assert fleet.power == expected
    assert fleet.holds() == ([] if expected == "mains" else [f"power {expected}"])


@pytest.mark.parametrize("status,completed,issues,errors,expected,label", [
    ("healthy", 2, 0, 0, "healthy", "Probes completed 2"),
    ("healthy", 1, 1, 0, "degraded", "Storage issues 1"),
    ("critical", 2, 1, 0, "critical", "Storage issues 1"),
    ("degraded", 1, 0, 1, "degraded", "Probe errors 1"),
    ("unknown", 0, 0, 2, "unknown", "Probe errors 2"),
    ("healthy", 0, 0, 0, "unknown", "No verified storage probes"),
    ("healthy", 1, False, 0, "unknown", "Storage counts unavailable"),
])
def test_storage_counts(mock_lab, status, completed, issues, errors, expected, label):
    _, store = mock_lab
    store.record_snapshot("private-array", "storage", status, "private-drive", {"metrics": {
        "probes_succeeded": completed, "issue_count": issues, "error_count": errors}})
    info = invoke("chat", "--json", "show storage")
    assert label in info and expected in info
    card = invoke("chat", "--discord-preview", "show storage")
    assert "private" not in info + card and "Probes completed" not in card
    reason = "read-only" if expected == "healthy" else expected
    assert json.loads(invoke("chat", "--json", "update all"))["groups"] == {reason: [1]}
    assert "private-drive" not in invoke("status", "--no-poll")


def test_optional_collector_adapters(mock_lab):
    from clawops.adapters import storage_power

    if not hasattr(storage_power, "UpsAdapter"):
        pytest.skip("Backend has storage and power parsers only")
    from clawops.config import StorageProbeConfig, UpsTargetConfig

    _, store = mock_lab
    reading = "ups.status: OL CHRG\nbattery.charge: 84\nbattery.runtime: 1800"
    ups = storage_power.UpsAdapter(UpsTargetConfig(), run_fn=lambda _: (0, reading))
    disks = storage_power.StorageAdapter(
        StorageProbeConfig(smart_devices=["/dev/sample"]),
        run_fn=lambda _: (0, json.dumps({"smart_status": {"passed": False}})),
    )
    for adapter in (ups, disks):
        result = adapter.poll()
        store.record_snapshot(result.target_id, result.source, result.status.value,
                              result.summary, {"metrics": result.metrics})
    power = invoke("chat", "show power")
    assert "mains" in power and "84% charged" in power
    storage = invoke("chat", "--json", "show storage")
    assert "critical" in storage and "Storage issues 1" in storage and "/dev/" not in storage


@pytest.fixture
def sandbox_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAWOPS_SIM_DIR", str(tmp_path))
    monkeypatch.setenv("CLAWOPS_CONFIG", str(tmp_path / "missing.yaml"))

    def forbidden(*args, **kwargs):
        pytest.fail("Simulator tried to access a host service or store")

    for name in ("load_config", "CollectorEngine", "_build_store", "CommandSafetyGate", "UpdateStateMachine"):
        monkeypatch.setattr(cli, name, forbidden)
    return tmp_path


def test_sandbox_skill_examples(sandbox_dir):
    import re
    import shlex

    root = Path(__file__).parent
    config = json.loads((root / "openclaw.simulator.json5").read_text())
    assert config["skills"]["load"]["extraDirs"] == ["./openclaw/simulator"]
    skill = (root / "simulator/clawops-simulator/SKILL.md").read_text(encoding="utf-8")
    commands = re.findall(r"`(clawops [^`]+)`", skill)
    assert len(commands) == 9
    invoke("sandbox-feed", "--once")
    frame, = sandbox_dir.iterdir()
    before = frame.read_bytes()
    for command in commands:
        binary, verb, request = shlex.split(command)
        assert (binary, verb) == ("clawops", "sandbox-query")
        reply = invoke(verb, request)
        data = json.loads(reply)
        assert "SIMULATION" in reply and "details" not in data and "node-0" not in reply
        if request == "review":
            assert data["allowed_mentions"] == {"parse": []}
            assert "components" not in data
        if request == "update nodes 1-8":
            assert data["groups"] == {"review only": [1, 2, 3, 5, 6, 8], "read-only": [4], "critical": [7]}
    assert list(sandbox_dir.iterdir()) == [frame] and frame.read_bytes() == before


@pytest.mark.parametrize("scenario,expected", [
    ("battery", "power battery"), ("wan2", "WAN2"), ("outage", "WAN2, power battery"),
    ("disk", "Degraded"), ("missing", "uplink unknown"),
])
def test_sandbox_scenarios_and_recovery(sandbox_dir, scenario, expected):
    invoke("sandbox-feed", "--once", "--scenario", scenario)
    reply = invoke("sandbox-query", "update nodes 1-8")
    assert expected in reply and "No updates queued" in reply
    invoke("sandbox-feed", "--once")
    assert "review only" in invoke("sandbox-query", "update node 1")


def test_sandbox_refresh_and_expiry(sandbox_dir, monkeypatch):
    now = 1_800_000_000
    monkeypatch.setattr(cli.time, "time", lambda: now)
    monkeypatch.setattr(cli.time, "time_ns", lambda: now * 10**9)
    ticks = []

    def advance(seconds):
        nonlocal now
        assert seconds == 15
        ticks.append(cli._feed_file().read_bytes())
        if len(ticks) == 2:
            raise KeyboardInterrupt
        now += seconds

    monkeypatch.setattr(cli.time, "sleep", advance)
    invoke("sandbox-feed", code=1)
    assert ticks[0] != ticks[1]
    now += 45
    assert "SIMULATION" in invoke("sandbox-query", "status")
    now += 1
    for request in ("update nodes 1-8", "review", "status"):
        assert "Hold" in invoke("sandbox-query", request, code=1)
    now -= 47
    assert "Hold" in invoke("sandbox-query", "status", code=1)


def test_sandbox_invalid_data_and_unsupported_requests(sandbox_dir):
    assert "Hold" in invoke("sandbox-query", "status", code=1)
    assert not list(sandbox_dir.iterdir())
    for invalid in (b"private", b"ccops-v1 1800000000000000000 private", b"x" * 100, b"\xff"):
        cli._feed_file().write_bytes(invalid)
        result = invoke("sandbox-query", "status", code=1)
        assert "Hold" in result and "private" not in result
    invoke("sandbox-feed", "--scenario", "invalid", code=2)
    invoke("sandbox-feed", "--once")
    for request in ("card approve", "update nodes 9", "poll", "wan", "sandbox-feed"):
        assert "Unsupported" in invoke("sandbox-query", request, code=1)
