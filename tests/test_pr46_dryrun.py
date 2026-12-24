"""PR 46 review fixes in the dry-run check: what is sent, where it goes, and what the answer may claim."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

import clawops.gui as gui_mod
from clawops import plan_verifier
from clawops.approvals import ApprovalError, ApprovalQueue
from clawops.config import ClawOpsConfig, RemoteNodeConfig
from clawops.demo.gui_feed import DemoFeed
from clawops.gui import create_app
from clawops.plan_verifier import ExecutionPlan, ModelReview
from clawops.store import StateStore

TOKEN = "t" * 32
H = {"X-ClawOps-Token": TOKEN}
JS = (Path(__file__).resolve().parent.parent / "clawops/gui/static/app.js").read_text(encoding="utf-8")


def _node(name: str, port: int, **kw) -> dict:
    return {"name": name, "url": f"http://127.0.0.1:{port}", "token_env": f"CLAWOPS_{name.upper()}_READ",
            "maintenance_token_env": f"CLAWOPS_{name.upper()}_MAINT", **kw}


class Env:
    def __init__(self, tmp_path, nodes):
        self.cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path}, remote_nodes=nodes,
                                 gating={"allowlisted_mutable_targets": ["db-primary", "web-2"]})
        self.store = StateStore(tmp_path)
        self.client = TestClient(create_app(self.cfg, self.store, poll=False, token=TOKEN), base_url="http://127.0.0.1")
        self.queue = ApprovalQueue(self.store, self.cfg)

    def approve(self, made: dict) -> str:
        self.queue.decide(made["id"], True, "cli")
        return made["id"]

    def command(self, command: str, target: str) -> str:
        return self.approve(self.queue.request(command, "scope", target, "out_of_scope", "fail_closed"))

    def plan(self, *steps: dict, goal: str = "Do it") -> str:
        full = [{"step_id": f"s{i}", "target": "web", "description": "Step", "rollback_plan": "Undo", **s} for i, s in enumerate(steps, 1)]
        return self.approve(self.queue.request_plan(ExecutionPlan.model_validate({"goal": goal, "steps": full}), "req"))

    def check(self, approval_id: str) -> httpx.Response:
        return self.client.post("/api/cleanup/preview", headers=H, json={"approval_id": approval_id})

    def log(self) -> list[tuple[str, dict]]:
        return [(r["outcome"], r["details"]) for r in self.store.recent_actions(limit=50) if r["action_type"] == "approval"]


@pytest.fixture()
def sent(monkeypatch):
    """Every request that would leave the GUI, answered by `sent.reply`."""
    class Sent(list):
        reply = staticmethod(lambda url, body: httpx.Response(200, json={
            "dry_run": True, "detail": "dry-run ok", "results": [{"action": a, "status": "planned", "dry_run": True} for a in body.get("actions", [])]}))
    calls = Sent()

    def post(url, *, headers, json, **kw):
        calls.append((url, headers["Authorization"], json))
        out = calls.reply(url, json)
        if isinstance(out, Exception):
            raise out
        return out

    monkeypatch.setattr(gui_mod.httpx, "post", post)
    for name in ("WEB", "DB"):
        monkeypatch.setenv(f"CLAWOPS_{name}_READ", f"read-{name}")
        monkeypatch.setenv(f"CLAWOPS_{name}_MAINT", f"maint-{name}")
    return calls


@pytest.fixture()
def env(tmp_path, sent):
    return Env(tmp_path, [_node("web", 1001), _node("db", 1002)])


# --- finding 1: exact target only

@pytest.mark.parametrize("target", ["db-primary", "web-2", "WEB"])
def test_a_target_without_its_own_node_agent_is_never_sent_to_another(tmp_path, sent, target) -> None:
    env = Env(tmp_path, [_node("web", 1001)])
    out = env.check(env.command("systemctl restart sshd", target)).json()
    assert sent == [] and out["node_calls"] == [] and out["dry_run"] is False
    assert "no node agent for this target" in out["not_dry_run"][0]["reason"]


# --- finding 2 and "also noticed": typed steps

def test_every_step_goes_to_its_own_target_and_the_goal_is_not_read(env, sent) -> None:
    aid = env.plan({"action_type": "restart_service", "service": "nginx"},
                   {"action_type": "install_package", "target": "db", "packages": ["jq", "htop"]},
                   {"action_type": "cleanup", "target": "db", "cleanup_actions": ["pkg_cache"]},
                   {"action_type": "audit_readonly"}, goal="Restart web docker and install vim then clean")
    out = env.check(aid).json()
    assert [(u, a, {k: v for k, v in b.items() if k != "dry_run"}) for u, a, b in sent] == [
        ("http://127.0.0.1:1001/v1/maintenance/restart", "Bearer maint-WEB", {"service": "nginx"}),
        ("http://127.0.0.1:1002/v1/maintenance/install", "Bearer maint-DB", {"package": "jq"}),
        ("http://127.0.0.1:1002/v1/maintenance/install", "Bearer maint-DB", {"package": "htop"}),
        ("http://127.0.0.1:1002/v1/maintenance/cleanup", "Bearer maint-DB", {"actions": ["pkg_cache"], "max_age_days": 7})]
    assert all(b["dry_run"] is True for _, _, b in sent)
    assert [s["step"] for s in out["not_dry_run"]] == ["s4"] and out["status"] == "partial" and out["dry_run"] is False
    assert "NOT dry-run" in out["report"]


@pytest.mark.parametrize("step", [
    {"action_type": "audit_readonly", "description": "Audit why cleanup failed"},
    {"action_type": "restart_service", "description": "Restart nginx"},
    {"action_type": "cleanup", "description": "Run journal_vacuum"},
])
def test_an_action_is_never_guessed_from_wording(env, sent, step) -> None:
    out = env.check(env.plan(step, goal="Clean up web and restart docker")).json()
    assert sent == [] and len(out["not_dry_run"]) == 1 and out["status"] == "not_run"


@pytest.mark.parametrize("command", ["true && systemctl restart nginx", "systemctl restart nginx sshd", "echo cleanup",
                                     "apt install jq htop", "systemctl restart nginx; id"])
def test_only_a_whole_plain_command_is_dry_run(env, sent, command) -> None:
    out = env.check(env.command(command, "web")).json()
    assert sent == [] and len(out["not_dry_run"]) == 1


def test_approver_sees_the_typed_fields_and_they_are_bound(env) -> None:
    def ask(service):
        return env.queue.request_plan(ExecutionPlan.model_validate({"goal": "g", "steps": [
            {"step_id": "s1", "action_type": "restart_service", "target": "web", "description": "Restart it", "service": service,
             "rollback_plan": "Undo"}]}), "same request")
    first, second = ask("nginx"), ask("sshd")
    assert first["id"] != second["id"] and first["fingerprint"] != second["fingerprint"]
    assert "Service: `nginx`" in first["detail"] and "Service: `sshd`" in second["detail"]
    unnamed = ask("")
    assert "cannot be dry-run" in unnamed["detail"]


def test_two_plans_with_one_goal_get_two_approvals_and_all_targets_are_shown(env, monkeypatch) -> None:
    monkeypatch.setattr(plan_verifier, "_call_ollama_reviewer", lambda cfg, *, model, role, **kw: ModelReview(
        model=model, role=role, ran=True, verdict="approve"))
    ids = []
    for svc in ("nginx", "sshd"):
        plan = {"goal": "Restart it", "steps": [{"step_id": f"s{i}", "action_type": "restart_service", "target": t, "service": svc,
                                                 "description": f"Restart {svc}", "rollback_plan": "Undo"}
                                                for i, t in enumerate(("web", "db", "db-primary", "web-2", "web"))]}
        ids.append(env.client.post("/api/verify-plan", headers=H, json={
            "plan_text": json.dumps(plan), "user_request": "restart", "external_ai": False, "use_llm": True, "request_approval": True}).json()["approval_id"])
    assert None not in ids and ids[0] != ids[1]
    shown = env.queue.get(ids[0])["detail"]
    assert all(f"on `{t}`" in shown for t in ("web", "db", "db-primary", "web-2")) and shown.count("Service: `nginx`") == 5


def test_changed_or_missing_stored_steps_are_refused(env, sent) -> None:
    aid = env.plan({"action_type": "restart_service", "service": "nginx"})
    for value in ("", '{"goal":"x","steps":[]}'):
        with env.store._connect() as conn:
            conn.execute("UPDATE approvals SET plan=? WHERE id=?", (value, aid))
        assert env.check(aid).status_code == 403
    assert sent == []


@pytest.mark.parametrize("step", [
    {"action_type": "install_package", "packages": ["jq"], "service": "nginx"}, {"action_type": "restart_service", "service": "a b"},
    {"action_type": "cleanup", "cleanup_actions": ["rm_all"]}, {"action_type": "audit_readonly", "cleanup_actions": ["pkg_cache"]},
])
def test_stage0_refuses_wrong_typed_fields(step) -> None:
    plan = ExecutionPlan.model_validate({"goal": "g", "steps": [
        {"step_id": "s1", "target": "web", "description": "d", "rollback_plan": "r", **step}]})
    assert plan_verifier.verify_execution_plan(plan, user_request="x", enable_llm=False).verdict == "rejected"


def test_more_requests_than_the_limit_are_listed_not_dropped(env, sent) -> None:
    out = env.check(env.plan({"action_type": "install_package", "packages": [f"pkg{i}" for i in range(45)]})).json()
    assert len(sent) == 40 and len(out["not_dry_run"]) == 5 and out["dry_run"] is False


# --- finding 3: the window, and an honest log

def test_an_expired_approval_is_refused_and_a_dry_run_is_not_a_use(env, sent) -> None:
    aid = env.command("systemctl restart nginx", "web")
    assert env.check(aid).status_code == 200 and env.check(aid).status_code == 200
    assert [o for o, _ in env.log()].count("dry_run_checked") == 2 and "used" not in [o for o, _ in env.log()]
    assert env.log()[0][1]["sent"] == 1 and env.log()[0][1]["confirmed"] == 1
    assert env.queue.consume("systemctl restart nginx", "scope", "web") is True
    assert env.check(aid).status_code == 403                                    # used
    old = env.command("systemctl restart sshd", "web")
    with env.store._connect() as conn:
        conn.execute("UPDATE approvals SET decided_ts=?, expires=? WHERE id=?", (time.time() - 901, 1.0, old))
    before = len(sent)
    r = env.check(old)
    assert r.status_code == 403 and "expired" in r.json()["detail"] and len(sent) == before
    with pytest.raises(ApprovalError):
        env.queue.approved_action(old)


def test_dry_run_checks_are_in_the_decision_list_and_nothing_sent_is_not_logged(env, sent) -> None:
    env.check(env.command("systemctl restart nginx", "web"))
    assert "dry_run_checked" in [d["outcome"] for d in env.client.get("/api/overview", headers=H).json()["decisions"]]
    env.check(env.command("systemctl restart nginx", "db-primary"))
    assert [o for o, _ in env.log()].count("dry_run_checked") == 1


# --- finding 4: claims

@pytest.mark.parametrize("reply, status, outcome", [
    (httpx.Response(401, json={"detail": "unauthorized"}), "not_run", "not_run"),
    (httpx.Response(403, json={"detail": "not allowlisted"}), "not_run", "not_run"),
    (httpx.Response(500, text="x"), "unconfirmed", "unconfirmed"),
    (httpx.Response(502, text="x"), "unconfirmed", "unconfirmed"),
    (httpx.Response(500, json={"detail": "restart failed: x"}), "alert", "alert"),
    (httpx.Response(500, json={"committed": False, "rolled_back": False}), "alert", "alert"),
    (httpx.Response(200, json={"committed": False, "rolled_back": False}), "alert", "alert"),
    (httpx.ConnectError("no"), "not_run", "not_run"),
    (httpx.ReadTimeout("slow"), "unconfirmed", "unconfirmed"),
    (httpx.Response(200), "unconfirmed", "unconfirmed"),
    (httpx.Response(200, json=[1]), "unconfirmed", "unconfirmed"),
    (httpx.Response(200, json={"dry_run": "true"}), "unconfirmed", "unconfirmed"),
    (httpx.Response(200, json={"dry_run": 1}), "unconfirmed", "unconfirmed"),
    (httpx.Response(200, json={"dry_run": False, "restarted": True, "detail": "restarted nginx"}), "alert", "alert"),
    (httpx.Response(200, json={"dry_run": True, "restarted": True}), "alert", "alert"),
    (httpx.Response(500, json={"dry_run": False}), "alert", "alert"),
])
def test_success_is_only_claimed_for_http_200_and_dry_run_true(env, sent, reply, status, outcome) -> None:
    sent.reply = lambda url, body: reply
    out = env.check(env.command("systemctl restart nginx", "web")).json()
    assert (out["status"], out["node_calls"][0]["outcome"], out["dry_run"]) == (status, outcome, False)
    assert "Nothing was changed" not in out["report"] and "0 live mutations" not in out["report"]
    if outcome == "alert":
        assert out["report"].startswith("WARNING")
    assert out["executed"] is (False if outcome == "not_run" else None)


def test_an_unconfirmed_answer_keeps_the_words_of_the_node(env, sent) -> None:
    for reply in (httpx.Response(200, json={"detail": "restarted nginx"}), httpx.Response(503, json={"detail": "restarted nginx"})):
        sent.reply = lambda url, body: reply
        out = env.check(env.command("systemctl restart nginx", "web")).json()
        assert out["status"] == "unconfirmed" and "restarted nginx" in out["report"] and out["executed"] is None


def test_an_install_that_stopped_before_apply_is_unconfirmed_not_an_alert(env, sent) -> None:
    timeline = ["PREFLIGHT"]
    sent.reply = lambda url, body: httpx.Response(200, json={"committed": False, "rolled_back": False, "timeline": timeline,
                                                             "reason": "no supported package manager detected"})
    step = {"action_type": "install_package", "packages": ["jq"]}
    out = env.check(env.plan(step)).json()
    assert out["status"] == "unconfirmed" and "no supported package manager" in out["report"]
    timeline.append("APPLY")
    assert env.check(env.plan(step, goal="again")).json()["status"] == "alert"


def test_a_confirmed_install_dry_run_is_not_an_alert(env, sent) -> None:
    sent.reply = lambda url, body: httpx.Response(200, json={"dry_run": True, "committed": False, "rolled_back": False})
    out = env.check(env.plan({"action_type": "install_package", "packages": ["jq"]})).json()
    assert out["status"] == "confirmed" and out["executed"] is False


def test_an_alert_stops_the_remaining_steps(env, sent) -> None:
    sent.reply = lambda url, body: httpx.Response(200, json={"dry_run": False})
    out = env.check(env.plan({"action_type": "restart_service", "service": "nginx"}, {"action_type": "restart_service", "service": "sshd"})).json()
    assert len(sent) == 1 and "did not honour dry_run" in out["not_dry_run"][0]["reason"]


def test_cleanup_results_are_summarised(env, sent) -> None:
    states = {"journal_vacuum": "planned", "pkg_cache": "failed"}
    sent.reply = lambda url, body: httpx.Response(200, json={"dry_run": True, "results": [
        {"action": a, "status": s, "dry_run": True} for a, s in states.items()]})
    step = {"action_type": "cleanup", "cleanup_actions": ["journal_vacuum", "pkg_cache"]}
    out = env.check(env.plan(step)).json()
    assert out["node_calls"][0]["outcome"] == "failed" and "pkg_cache failed" in out["report"] and out["status"] == "partial"
    states.pop("pkg_cache")
    out = env.check(env.plan(step, goal="again")).json()
    assert out["node_calls"][0]["outcome"] == "unconfirmed" and "pkg_cache not reported" in out["report"]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_page_is_green_only_for_a_confirmed_dry_run() -> None:
    fn = re.search(r"^function dryRunView\(.*?^}$", JS, re.M | re.S).group(0)
    cases = [{"status": s, "node_calls": [{"outcome": o, "target": "web", "endpoint": "/e", "detail": "d", "http_status": 200}],
              "not_dry_run": [{"step": "s2", "target": "db", "reason": "why"}]}
             for s, o in (("confirmed", "confirmed"), ("alert", "alert"), ("simulated", "simulated"), ("unconfirmed", "unconfirmed"), ("x", "new"))]
    run = subprocess.run(["node", "-"], input=f"{fn}\nconsole.log(JSON.stringify({json.dumps(cases)}.map(dryRunView)))",
                         capture_output=True, text=True, timeout=30, encoding="utf-8")
    out = json.loads(run.stdout)
    assert [v["tone"] for v in out] == ["ok", "bad", "warn", "warn", "warn"]
    assert [v["rows"][0]["health"] == "healthy" for v in out] == [True, False, False, False, False]
    assert all(v["rows"][1]["word"] == "NOT dry-run" for v in out)
    assert "0 live mutations" not in JS and "a.valid_until > Date.now()" in JS


# --- finding 6: only the demo simulates

def test_without_a_node_agent_nothing_is_invented_and_the_demo_says_simulated(tmp_path, sent) -> None:
    env = Env(tmp_path, [])
    out = env.check(env.command("systemctl restart nginx", "db-primary")).json()
    assert out["node_calls"] == [] and out["status"] == "not_run" and "200" not in out["report"]
    cfg, store, feed, directory = DemoFeed.create()
    try:
        client = TestClient(create_app(cfg, store, demo=feed, poll=False, token=TOKEN), base_url="http://127.0.0.1")
        queue = ApprovalQueue(store, cfg)
        aid = next(a["id"] for a in queue.pending() if a["command"] == "systemctl restart nginx")
        queue.decide(aid, True, "cli")
        out = client.post("/api/cleanup/preview", headers=H, json={"approval_id": aid}).json()
        assert out["status"] == "simulated" and out["node_calls"][0]["http_status"] is None and sent == []
    finally:
        shutil.rmtree(directory, ignore_errors=True)


# --- finding 10: the maintenance token

def test_equal_token_variables_are_refused() -> None:
    with pytest.raises(ValueError):
        RemoteNodeConfig(name="web", url="http://127.0.0.1", token_env="CLAWOPS_A", maintenance_token_env="CLAWOPS_A")
    with pytest.raises(ValueError):
        ClawOpsConfig(remote_nodes=[_node("web", 1), _node("db", 2, token_env="CLAWOPS_WEB_MAINT")])


def test_equal_token_variables_are_refused_whatever_the_case(monkeypatch) -> None:
    monkeypatch.setenv("CLAWOPS_ALLOW_ANY_ENV", "1")
    with pytest.raises(ValueError):
        RemoteNodeConfig(name="web", url="http://127.0.0.1", token_env="Web_Token", maintenance_token_env="WEB_TOKEN")


@pytest.mark.parametrize("url, extra, allowed", [
    ("http://192.0.2.10:8787", {}, False), ("https://192.0.2.10", {}, False), ("https://192.0.2.10", {"verify_tls": True}, True),
    ("http://192.0.2.10", {"verify_tls": True}, False), ("http://192.0.2.10", {"allow_insecure_maintenance": True}, True),
    ("http://127.0.0.5", {}, True), ("http://localhost", {}, True), ("http://[::1]", {}, True),
    ("http://100.64.0.1", {}, True), ("http://100.128.0.1", {}, False),  # privacy-ok
    ("http://node.example.ts.net", {}, False), ("http://127.0.0.1.example.com", {}, False),
])
def test_token_only_goes_over_a_private_channel(tmp_path, sent, url, extra, allowed) -> None:
    env = Env(tmp_path, [_node("web", 1, **{"url": url, **extra})])
    out = env.check(env.command("systemctl restart nginx", "web")).json()
    assert bool(sent) is allowed
    if not allowed:
        assert "token is not sent" in out["report"] and "allow_insecure_maintenance" in out["report"]
