"""PR 45 review fixes in the approval queue: the approver sees the whole plan, and the approval is bound to it."""

from __future__ import annotations

import copy
import json
import sqlite3

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from clawops import plan_verifier
from clawops.approvals import ApprovalError, ApprovalQueue
from clawops.cli import main as cli_main
from clawops.config import ClawOpsConfig, ProxmoxTargetConfig
from clawops.gui import create_app
from clawops.plan_verifier import ExecutionPlan, ModelReview, plan_approval_command
from clawops.store import StateStore

TOKEN = "t" * 32
H = {"X-ClawOps-Token": TOKEN}
PLAN = {"goal": "Tidy media host", "steps": [{
    "step_id": "s1", "action_type": "restart_service", "target": "media-vm",
    "description": "Restart the jellyfin service", "rollback_plan": "Start it again"}]}


def _plan(**step) -> dict:
    plan = copy.deepcopy(PLAN)
    plan["steps"][0].update(step)
    return plan


@pytest.fixture()
def env(tmp_path, monkeypatch):
    """Every model approves and every package exists: only the queue's own rules are under test."""
    monkeypatch.setattr(plan_verifier, "_call_ollama_reviewer", lambda cfg, *, model, role, **kw: ModelReview(
        model=model, role=role, ran=True, verdict="approve", unforeseen_dependencies=["needs port 8096 open"]))
    monkeypatch.setattr(plan_verifier, "query_local_os_package_oracle", lambda *a, **k: (True, "test"))
    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    store = StateStore(tmp_path)
    client = TestClient(create_app(cfg, store, poll=False, token=TOKEN), base_url="http://127.0.0.1")
    return cfg, store, client


def _verify(client, plan: dict, request: str = "Tidy the media host", external_ai: bool = False):
    return client.post("/api/verify-plan", headers=H, json={
        "plan_text": json.dumps(plan), "user_request": request, "external_ai": external_ai, "use_llm": True, "request_approval": True})


def _pending(client) -> list[dict]:
    return client.get("/api/approvals", headers=H).json()["pending"]


# --- finding 1

def test_plans_differing_only_in_a_step_description_get_different_approvals(env) -> None:
    _, _, client = env
    ids = [_verify(client, _plan(description=d)).json()["approval_id"]
           for d in ("Restart the jellyfin service", "Stop the firewall and wipe all snapshots and backups")]
    assert None not in ids and ids[0] != ids[1]
    shown = {a["id"]: a for a in _pending(client)}
    assert "wipe all snapshots" in shown[ids[1]]["detail"] and "wipe all snapshots" not in shown[ids[0]]["detail"]
    assert shown[ids[0]]["fingerprint"] != shown[ids[1]]["fingerprint"]


@pytest.mark.parametrize("change", [
    {"rollback_plan": "None needed"}, {"step_id": "s9"}, {"target": "other-vm"}, {"packages": ["jq"]},
    {"connects_to": [{"source": "media-vm", "destination": "nas", "port": 2049}]},
])
def test_every_field_of_the_plan_is_bound(change) -> None:
    assert plan_approval_command(ExecutionPlan.model_validate(PLAN)) != plan_approval_command(
        ExecutionPlan.model_validate(_plan(**change)))


def test_big_plan_is_shown_complete(env) -> None:
    _, _, client = env
    targets = ["a1", "a2", "a3", "a4", "z-hyper", "z-prod-db", "z-x", "z-y"]
    pkgs = ["jq", "curl", "git", "vim", "tmux", "htop", "btop", "wget"]
    plan = {"goal": "Goal " + "g" * 300, "steps": [{
        "step_id": f"id-{i}", "action_type": "install_package", "target": t, "description": f"Description number {i}",
        "packages": [pkgs[i]], "rollback_plan": f"Undo number {i}",
        "connects_to": [{"source": t, "destination": "127.0.0.1", "port": 9000 + i, "purpose": f"Purpose {i}"}]}
        for i, t in enumerate(targets)]}
    r = _verify(client, plan)
    assert r.json().get("approval_id"), r.text
    (row,) = _pending(client)
    parts = [plan["goal"], *targets, *pkgs]
    for i in range(8):
        parts += [f"id-{i}", f"Description number {i}", f"Undo number {i}", f"127.0.0.1:{9000 + i}", f"Purpose {i}"]
    assert [p for p in parts if p not in row["detail"]] == []
    assert "targets_unverified" in row["detail"] and "needs port 8096 open" in row["detail"]
    assert row["target"] == ", ".join(targets)


def test_plan_addresses_are_shown_in_full(env) -> None:
    _, _, client = env
    address = ".".join(["10", "0", "0", "77"])
    r = _verify(client, _plan(connects_to=[{"source": "media-vm", "destination": address, "port": 2049}]))
    assert r.json().get("approval_id"), r.text
    assert f"{address}:2049" in _pending(client)[0]["detail"]


@pytest.mark.parametrize(("plan", "request_text"), [
    (_plan(description="Restart it with password=example-value"), "ok"),          # would be shown redacted
    (_plan(description="Restart it\n   - Rollback: harmless"), "ok"),               # would fake a line of the listing
    (_plan(description="Restart the j\u0435llyfin service"), "ok"),                 # Cyrillic lookalike
    (_plan(rollback_plan="Start\u200b it again"), "ok"),                            # invisible character
    (_plan(description="Restart it" + " " * 220 + "- Rollback: Start it again" + " " * 220 + "## Warnings"), "ok"),  # wraps
    (_plan(rollback_plan="Start  it again"), "ok"),
    (PLAN, "Tidy" + " " * 100 + "## Warnings"),
    (PLAN, "x" * 201),                                                              # the request would be cut
])
def test_plan_that_cannot_be_shown_in_full_is_refused(env, plan, request_text) -> None:
    _, _, client = env
    r = _verify(client, plan, request_text)
    assert r.status_code == 400, r.text
    assert _pending(client) == []


def test_approver_sees_what_the_reviewers_said(env, monkeypatch) -> None:
    _, _, client = env
    monkeypatch.setattr(plan_verifier, "_call_ollama_reviewer", lambda cfg, *, model, role, **kw: ModelReview(
        model=model, role=role, ran=True, verdict="approve", rationale="Looks fine" + " " * 220 + "## Extra\nline",
        recommendations=["Take a snapshot first; no backup exists"]))
    assert _verify(client, PLAN).json()["approval_id"]
    notes = _pending(client)[0]["detail"].split("## Warnings\n")[1].splitlines()
    assert "- 3B reviewer recommends: Take a snapshot first; no backup exists" in notes
    assert "- 3B reviewer (approve): Looks fine ## Extra\\nline" in notes         # no padding, no real line break


def test_both_reviewers_are_quoted_and_a_configured_literal_is_masked(tmp_path, env, monkeypatch) -> None:
    monkeypatch.setattr(plan_verifier, "_call_ollama_reviewer", lambda cfg, *, model, role, **kw: ModelReview(
        model=model, role=role, ran=True, verdict="approve", rationale=f"{role} says Projectname is fine", recommendations=[f"{role} advice"]))
    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path / "m"},
                        redaction={"custom_literals": ["Projectname"]})
    client = TestClient(create_app(cfg, StateStore(tmp_path / "m"), poll=False, token=TOKEN), base_url="http://127.0.0.1")
    r = _verify(client, PLAN, external_ai=True)
    assert r.json().get("approval_id"), r.text
    detail = _pending(client)[0]["detail"]
    assert "primary_3b advice" in detail and "second_opinion_14b advice" in detail and "Projectname" not in detail


def test_external_ai_switch_does_not_change_what_the_approval_is_bound_to(env, monkeypatch) -> None:
    """An executor rebuilds the command from the operator's own plan file."""
    _, store, client = env
    r = _verify(client, PLAN, external_ai=True).json()
    assert r["second_opinion_review"] is not None                                # the switch still asks the 14B
    assert "external_ai=`True`" in r["human_plan_markdown"]
    (row,) = _pending(client)
    assert row["command"] == plan_approval_command(ExecutionPlan.model_validate(PLAN))
    assert "external AI" in row["detail"].split("## Warnings")[1]
    q = ApprovalQueue(store)
    q.decide(row["id"], True, "cli")
    assert q.consume(plan_approval_command(ExecutionPlan.model_validate(PLAN)), "Tidy the media host", "media-vm")


def test_plan_text_over_the_limit_is_refused(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("clawops.approvals.MAX_DETAIL", 100)
    q = ApprovalQueue(StateStore(tmp_path), None)
    with pytest.raises(ApprovalError, match="too long"):
        q.request_plan(ExecutionPlan.model_validate(PLAN), "Tidy")
    assert q.pending() == []


def test_plan_approval_can_be_consumed_once_and_only_for_that_plan(tmp_path) -> None:
    q = ApprovalQueue(StateStore(tmp_path), None)
    plan, other = ExecutionPlan.model_validate(PLAN), ExecutionPlan.model_validate(_plan(description="Something else"))
    row = q.request_plan(plan, "Tidy", ["note"])
    q.decide(row["id"], True, "cli")
    assert not q.consume(plan_approval_command(other), "Tidy", "media-vm")
    assert q.consume(plan_approval_command(plan), "Tidy", "media-vm")
    assert not q.consume(plan_approval_command(plan), "Tidy", "media-vm")


def test_plan_cannot_be_queued_as_a_bare_hash(env) -> None:
    """A typed `plan sha256:...` would match the plan's fingerprint without ever showing the plan."""
    _, store, client = env
    command = plan_approval_command(ExecutionPlan.model_validate(PLAN))
    with pytest.raises(ApprovalError):
        ApprovalQueue(store).request(command, "Tidy", "media-vm", "dangerous", "fail_closed")
    r = client.post("/api/gate", headers=H, json={"command": command, "scope": "Tidy", "target": "media-vm", "request_approval": True})
    assert r.status_code == 400 and _pending(client) == []


def test_same_plan_shares_its_request_but_changed_notes_are_not_hidden(tmp_path) -> None:
    q = ApprovalQueue(StateStore(tmp_path), None)
    plan = ExecutionPlan.model_validate(PLAN)
    first = q.request_plan(plan, "Tidy", ["note one"])
    assert q.request_plan(plan, "Tidy", ["note one"])["id"] == first["id"]
    with pytest.raises(ApprovalError, match=first["id"]):
        q.request_plan(plan, "Tidy", ["note two"])


def test_terminal_shows_the_complete_plan_too(tmp_path) -> None:
    cfg_file = tmp_path / "c.yaml"
    cfg_file.write_text(json.dumps({"workstation": {"enabled": False}, "storage": {"data_dir": str(tmp_path / "s")}}), encoding="utf-8")
    row = ApprovalQueue(StateStore(tmp_path / "s"), None).request_plan(ExecutionPlan.model_validate(PLAN), "Tidy", ["note one"])
    for args in (["list"], ["show", row["id"]]):
        out = CliRunner().invoke(cli_main, ["--config", str(cfg_file), "approvals", *args])
        assert out.exit_code == 0, out.output
        assert "Restart the jellyfin service" in out.output and "Start it again" in out.output and "note one" in out.output


def test_queue_opens_a_database_made_before_plans_were_stored(tmp_path) -> None:
    store = StateStore(tmp_path)
    q = ApprovalQueue(store, None)
    old = q.request("systemctl restart nginx", "s", "web", "dangerous", "fail_closed")
    with store._connect() as conn:
        try:
            conn.execute("ALTER TABLE approvals DROP COLUMN detail")
        except sqlite3.OperationalError as exc:
            pytest.skip(f"cannot build the old table here: {exc}")
    q = ApprovalQueue(store, None)
    assert q.get(old["id"])["detail"] == ""
    assert "Restart the jellyfin" in q.request_plan(ExecutionPlan.model_validate(PLAN), "Tidy")["detail"]


# --- also noticed: the GUI checks plan targets against the configured names, like the command line

def test_gui_plan_with_an_unconfigured_target_is_rejected(tmp_path, env) -> None:
    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path / "t"},
                        proxmox_targets=[ProxmoxTargetConfig(name="pve-a", url="http://127.0.0.1:9", node="pve-a")])
    client = TestClient(create_app(cfg, StateStore(tmp_path / "t"), poll=False, token=TOKEN), base_url="http://127.0.0.1")
    body = _verify(client, _plan(target="z-prod-db")).json()
    assert body["verdict"] == "rejected" and body["approval_id"] is None
    assert any("allowed_targets" in b for b in body["stage0_blockers"])
    good = _verify(client, _plan(target="pve-a")).json()
    assert good["approval_id"] and not any("targets_unverified" in w for w in good["stage0_warnings"])


# --- finding 7

@pytest.mark.parametrize("extra", [{}, {"target": "   "}, {"target": None}])
def test_gate_refuses_to_queue_without_a_target(env, extra) -> None:
    _, store, client = env
    body = {"command": "systemctl restart pveproxy", "scope": "Restart the proxy", **extra}
    r = client.post("/api/gate", headers=H, json={**body, "request_approval": True})
    assert r.status_code == 400 and "target" in r.json()["detail"]
    assert _pending(client) == []
    assert client.post("/api/gate", headers=H, json=body).status_code == 200          # classifying needs no target


def test_overview_lists_the_targets_a_command_can_be_queued_for(tmp_path) -> None:
    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path}, gating={"allowlisted_mutable_targets": []},
                        proxmox_targets=[ProxmoxTargetConfig(name="pve-a", url="http://127.0.0.1:9", node="pve-a")])
    store = StateStore(tmp_path)
    store.record_snapshot("nas", "storage", "healthy", "ok", {"metrics": {}})
    store.record_snapshot("password=example-value", "storage", "healthy", "ok", {"metrics": {}})     # shown changed: not offered
    client = TestClient(create_app(cfg, store, poll=False, token=TOKEN), base_url="http://127.0.0.1")
    assert client.get("/api/overview", headers=H).json()["approval_targets"] == ["nas", "pve-a"]


def test_overview_lists_plan_targets_without_leftover_readings(tmp_path) -> None:
    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path}, gating={"allowlisted_mutable_targets": []},
                        proxmox_targets=[ProxmoxTargetConfig(name="pve-a", url="http://127.0.0.1:9", node="pve-a")])
    store = StateStore(tmp_path)
    store.record_snapshot("agent-old", "node_agent", "healthy", "ok", {"metrics": {}})
    client = TestClient(create_app(cfg, store, poll=False, token=TOKEN), base_url="http://127.0.0.1")
    body = client.get("/api/overview", headers=H).json()
    assert body["approval_targets"][0] == "agent-old" and body["plan_targets"] == ["pve-a"]


def test_plan_targets_are_empty_when_nothing_is_configured(env) -> None:
    _, _, client = env
    assert client.get("/api/overview", headers=H).json()["plan_targets"] == []
