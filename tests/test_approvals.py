"""One approval queue, three ways to answer it (GUI, Discord via the CLI, terminal), one decision log."""

from __future__ import annotations

import threading
import time

import pytest
import yaml
from click.testing import CliRunner
from fastapi.testclient import TestClient

from clawops import fleetview
from clawops.approvals import ApprovalError, ApprovalQueue, fingerprint
from clawops.cli import main as cli_main
from clawops.config import ClawOpsConfig
from clawops.gui import create_app
from clawops.store import StateStore

TOKEN = "t" * 32
KEY = "k3y12345"  # privacy-ok
CMD = ("rm -rf /var/log/old", "Free disk space", "node-02")


@pytest.fixture()
def env(tmp_path):
    config = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    store = StateStore(tmp_path)
    return config, store, ApprovalQueue(store, config)


def ask(q, cmd=CMD, verdict="dangerous", **kw):
    return q.request(cmd[0], cmd[1], cmd[2], verdict, "fail_closed", "blocked", **kw)


def test_safe_commands_never_enter_the_queue(env):
    _, _, q = env
    with pytest.raises(ApprovalError):
        ask(q, verdict="safe")


def test_first_decision_wins_across_channels(env):
    _, _, q = env
    a = ask(q)
    q.decide(a["id"], True, "discord")
    for via, approve in (("gui", False), ("cli", True), ("gui", True)):
        with pytest.raises(ApprovalError, match="Already approved"):
            q.decide(a["id"], approve, via)
    assert q.get(a["id"])["decided_via"] == "discord"


def test_concurrent_decisions_produce_exactly_one_winner(env):
    config, store, q = env
    a = ask(q)
    results = []

    def go(approve, via):
        try:
            ApprovalQueue(store, config).decide(a["id"], approve, via)
            results.append(via)
        except ApprovalError:
            pass
    threads = [threading.Thread(target=go, args=(i % 2 == 0, ("gui", "discord", "cli")[i % 3])) for i in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(results) == 1
    assert len([d for d in fleetview.decisions(store, 50) if d["action"] == "approval" and d["outcome"] in ("approved", "denied")]) == 1


def test_approval_is_bound_to_the_exact_command_and_single_use(env):
    _, _, q = env
    a = ask(q)
    assert not q.consume(*CMD)                           # not approved yet
    q.decide(a["id"], True, "cli")
    assert not q.consume("rm -rf /var/log/other", CMD[1], CMD[2])   # different command
    assert not q.consume(CMD[0], "different scope", CMD[2])
    assert not q.consume(CMD[0], CMD[1], "other-node")
    assert q.consume(*CMD) is True
    assert q.consume(*CMD) is False                      # used up
    assert q.get(a["id"])["state"] == "used"


def test_denied_and_expired_requests_never_authorise(env):
    _, store, q = env
    d = ask(q)
    q.decide(d["id"], False, "gui")
    assert not q.consume(*CMD)
    e = ask(q, ("systemctl stop x", "s", "n"), ttl=30)
    with store._connect() as conn:
        conn.execute("UPDATE approvals SET expires=? WHERE id=?", (time.time() - 1, e["id"]))
    with pytest.raises(ApprovalError):
        q.decide(e["id"], True, "cli")
    assert q.get(e["id"])["state"] == "expired"
    assert not q.consume("systemctl stop x", "s", "n")


def test_stale_approval_cannot_be_consumed_later(env):
    _, store, q = env
    a = ask(q)
    q.decide(a["id"], True, "cli")
    with store._connect() as conn:
        conn.execute("UPDATE approvals SET decided_ts=? WHERE id=?", (time.time() - 5000, a["id"]))
    assert not q.consume(*CMD)


def test_fingerprint_prevents_approving_a_swapped_request(env):
    _, _, q = env
    a = ask(q)
    with pytest.raises(ApprovalError, match="changed"):
        q.decide(a["id"], True, "gui", fingerprint_prefix="0" * 12)
    assert q.get(a["id"])["state"] == "pending"


def test_fingerprint_has_no_concatenation_ambiguity():
    assert fingerprint("ab", "c", "d") != fingerprint("a", "bc", "d")


def test_duplicate_requests_share_one_pending_item(env):
    _, _, q = env
    assert ask(q)["id"] == ask(q)["id"]
    assert len(q.pending()) == 1


def test_stored_command_is_redacted_but_the_fingerprint_uses_the_original(env):
    _, _, q = env
    # A command with a secret in it is refused outright now: the approver could not see all of what they approve.
    with pytest.raises(ApprovalError):
        q.request("curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123' http://x", "s", "n", "dangerous", "fail_closed")
    assert not q.pending()


def test_decision_log_is_single_and_complete(env):
    _, store, q = env
    a = ask(q)
    q.decide(a["id"], True, "discord")
    q.consume(*CMD)
    log = [(d["action"], d["outcome"], d.get("via")) for d in fleetview.decisions(store, 20) if d["action"] == "approval"]
    assert ("approval", "requested", None) in log and ("approval", "approved", "discord") in log
    assert ("approval", "used", None) in log
    assert CMD[0] not in str(fleetview.decisions(store, 20))     # raw commands never reach the log view


# ---------------------------------------------------------------- GUI
@pytest.fixture()
def client(env):
    config, store, q = env
    app = create_app(config, store, poll=False, token=TOKEN, approval_key=KEY)
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        yield c, q


H = {"X-ClawOps-Token": TOKEN, "Content-Type": "application/json"}


def body(a, decision="approve", key=KEY, fp=None):
    return {"decision": decision, "key": key, "fingerprint": fp or a["fingerprint"]}


def test_gui_lists_and_decides(client):
    c, q = client
    a = ask(q)
    listing = c.get("/api/approvals", headers=H).json()
    assert listing["pending"][0]["id"] == a["id"] and listing["pending"][0]["command"] == CMD[0]
    r = c.post(f"/api/approvals/{a['id']}/decision", json=body(a), headers=H)
    assert r.status_code == 200 and r.json()["state"] == "approved" and r.json()["via"] == "gui"
    assert c.post(f"/api/approvals/{a['id']}/decision", json=body(a, "deny"), headers=H).status_code == 409
    assert q.consume(*CMD)


def test_gui_needs_token_and_the_separate_key(client):
    c, q = client
    a = ask(q)
    assert c.get("/api/approvals").status_code == 401
    assert c.post(f"/api/approvals/{a['id']}/decision", json=body(a),
                  headers={"Content-Type": "application/json"}).status_code == 401
    r = c.post(f"/api/approvals/{a['id']}/decision", json=body(a, key="wrong"), headers=H)
    assert r.status_code == 403 and q.get(a["id"])["state"] == "pending"
    page = c.get("/").text
    assert KEY not in page          # the key is never embedded in the page


def test_gui_locks_out_key_guessing(client):
    c, q = client
    a = ask(q)
    codes = [c.post(f"/api/approvals/{a['id']}/decision", json=body(a, key=f"bad{i}"), headers=H).status_code
             for i in range(7)]
    assert codes[:5] == [403] * 5 and codes[5:] == [429, 429]
    # more wrong keys are refused, but the right key is never turned away (junk must not lock the operator out)
    assert c.post(f"/api/approvals/{a['id']}/decision", json=body(a, key="bad9"), headers=H).status_code == 429
    assert c.post(f"/api/approvals/{a['id']}/decision", json=body(a), headers=H).status_code == 200


def test_gui_refuses_bad_ids_origins_and_extra_fields(client):
    c, q = client
    a = ask(q)
    assert c.post("/api/approvals/..%2f..%2fx/decision", json=body(a), headers=H).status_code in (404, 405)
    assert c.post("/api/approvals/zzzzzzzzzzzz/decision", json=body(a), headers=H).status_code == 404
    assert c.post(f"/api/approvals/{a['id']}/decision", json=body(a),
                  headers={**H, "Origin": "http://evil.example"}).status_code == 403
    assert c.post(f"/api/approvals/{a['id']}/decision", json={**body(a), "extra": 1}, headers=H).status_code == 422
    assert c.post(f"/api/approvals/{a['id']}/decision", json={**body(a), "decision": "maybe"}, headers=H).status_code == 422
    assert q.get(a["id"])["state"] == "pending"


def test_gui_approvals_can_be_turned_off(env):
    config, store, q = env
    a = ask(q)
    app = create_app(config, store, poll=False, token=TOKEN, approval_key=KEY, approvals=False)
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        assert c.get("/api/approvals", headers=H).json()["enabled"] is False
        assert c.post(f"/api/approvals/{a['id']}/decision", json=body(a), headers=H).status_code == 403
    assert q.get(a["id"])["state"] == "pending"


def test_gui_output_is_scrubbed(client):
    c, q = client
    with pytest.raises(ApprovalError):                       # hidden characters or secrets: never queued
        q.request("echo \x1b[31mhi 'Bearer abcdefghijklmnopqrstuvwxyz0123'", "s\x07", "n", "dangerous", "fail_closed")
    with pytest.raises(ApprovalError):                       # the same goes for the scope and the target
        q.request("echo hi", "s\x07", "n", "dangerous", "fail_closed")
    q.request("echo hi", "s", "n", "dangerous", "fail_closed")
    text = str(c.get("/api/approvals", headers=H).json())
    assert "\x1b" not in text and "\x07" not in text


def test_demo_gui_has_pending_approvals_and_key_prefilled():
    import shutil

    from clawops.demo.gui_feed import DemoFeed
    config, store, feed, directory = DemoFeed.create()
    try:
        app = create_app(config, store, demo=feed, poll=False, token=TOKEN)
        with TestClient(app, base_url="http://127.0.0.1:8765") as c:
            assert len(c.get("/api/approvals", headers=H).json()["pending"]) == 2
            sysinfo = c.get("/api/system", headers=H).json()
            assert sysinfo["approvals"]["key"]
            first = c.get("/api/approvals", headers=H).json()["pending"][0]
            r = c.post(f"/api/approvals/{first['id']}/decision", headers=H,
                       json={"decision": "deny", "key": sysinfo["approvals"]["key"], "fingerprint": first["fingerprint"]})
            assert r.status_code == 200
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_live_gui_never_reveals_the_key_through_the_api(client):
    c, _ = client
    assert c.get("/api/system", headers=H).json()["approvals"]["key"] is None


# ---------------------------------------------------------------- CLI / Discord contract
@pytest.fixture()
def cfg_file(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text(yaml.safe_dump({"workstation": {"enabled": False}, "storage": {"data_dir": str(tmp_path / "d")}}),
                    encoding="utf-8")
    return path


def run(cfg_file, *args, input=None):
    return CliRunner().invoke(cli_main, ["--config", str(cfg_file), "approvals", *args], input=input)


def test_cli_round_trip_for_discord(cfg_file):
    r = CliRunner().invoke(cli_main, ["--config", str(cfg_file), "gate", "rm -rf /var/log/old", "--scope", "free space",
                                      "--no-llm", "--request-approval", "--target", "node-02"])
    assert r.exit_code == 2 and "Approval requested" in r.output
    import json
    items = json.loads(run(cfg_file, "list", "--json").output)
    assert len(items) == 1
    ref = items[0]["id"]
    assert run(cfg_file, "approve", ref).exit_code != 0                       # asks for confirmation
    ok = run(cfg_file, "approve", ref, "--via", "discord", "--yes")
    assert ok.exit_code == 0 and "discord" in ok.output
    assert run(cfg_file, "deny", ref, "--via", "cli", "--yes").exit_code != 0   # first decision won
    c = ["--command", "rm -rf /var/log/old", "--scope", "free space", "--target", "node-02"]
    assert run(cfg_file, "consume", *c).exit_code == 0
    assert run(cfg_file, "consume", *c).exit_code == 3                          # single use
    assert run(cfg_file, "approve", ref, "--via", "gui", "--yes").exit_code != 0   # gui is not a CLI channel


def test_cli_prompt_requires_typing_the_id(cfg_file):
    CliRunner().invoke(cli_main, ["--config", str(cfg_file), "gate", "rm -rf /x", "--scope", "s", "--no-llm", "--request-approval"])
    import json
    ref = json.loads(run(cfg_file, "list", "--json").output)[0]["id"]
    assert run(cfg_file, "approve", ref, input="nope\n").exit_code != 0
    assert run(cfg_file, "approve", ref, input=f"{ref}\n").exit_code == 0
