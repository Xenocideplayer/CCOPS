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
KEY = "k3y12345abcdef01"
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
    assert 429 in more and more.count(403) <= 22


def test_spraying_ids_cannot_reset_the_lockout(client):
    c, q = client
    a = q.request("rm -rf /x", "r", "node-02", "dangerous", "fail_closed", "blocked")
    bad = lambda i, k: c.post(f"/api/approvals/{i}/decision", headers=H, json={"decision": "approve", "key": k * 16, "fingerprint": "0" * 12}).status_code
    assert [bad(a["id"], "x") for _ in range(5)] == [403] * 5 and bad(a["id"], "x") == 429
    for i in range(600):
        bad(f"{i:012x}", "y")
    assert bad(a["id"], "z") == 429                          # spraying made-up ids does not clear it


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
    for i in range(60):                                      # an attacker spraying junk
        c.post(f"/api/approvals/{i:012x}/decision", headers=H, json={"decision": "approve", "key": f"{i:016x}", "fingerprint": "0" * 12})
    r = c.post(f"/api/approvals/{a['id']}/decision", headers=H, json={"decision": "deny", "key": KEY, "fingerprint": a["fingerprint"]})
    assert r.status_code == 200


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
