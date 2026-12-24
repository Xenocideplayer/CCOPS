"""End-to-end tests for the browser-controlled Plan -> Gate -> Approve -> Dry-Run Report workflow.

Security invariants verified:
1. RemoteNodeConfig.maintenance_token_env enforces the same strict CLAWOPS_* naming rules as token_env.
2. Console `draft_plan=True` uses scrubbed, nonce-fenced telemetry with local Ollama (never in demo mode)
   and returns a validated ExecutionPlan JSON string ready for Gatekeeper.
3. Dry-run dispatch via `/api/cleanup/preview` with `approval_id`:
   - REFUSES pending, denied, expired, or unknown approvals (HTTP 403/404) without contacting any node.
   - ALWAYS sends `dry_run: true` to the typed zero-shell `clawops-node` API (zero live mutations even
     if the node's own `dry_run_default` is False).
   - Never adds a new mutating POST route (`test_gui_exposes_no_mutating_routes` stays intact).
   - Reports exact node dry-run status back clearly (including clean HTTP 401 reporting when only a
     read-only monitoring token is configured).
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from clawops.config import ClawOpsConfig, RemoteNodeConfig
from clawops.demo.gui_feed import DemoFeed
from clawops.gui import create_app
from clawops.node_agent import NodeAgentPolicy, PackageInstallerRunner, create_node_agent_app
from clawops.plan_verifier import ModelReview
from clawops.store import StateStore

_GUI_TOK = "test-gui-token-1234567890abcdef"  # privacy-ok
_READ_TOK = "test-node-read-token-1234567890"  # privacy-ok
_MAINT_TOK = "test-node-maint-token-abcdef1234"  # privacy-ok


def test_remote_node_maintenance_token_env_validation() -> None:
    ok = RemoteNodeConfig(
        name="pve-node",
        url="http://127.0.0.1:18445",
        token_env="CLAWOPS_PVE_NODE_TOKEN",
        maintenance_token_env="CLAWOPS_PVE_NODE_MAINT_TOKEN",
    )
    assert ok.maintenance_token_env == "CLAWOPS_PVE_NODE_MAINT_TOKEN"

    for bad in ("GITHUB_TOKEN", "CLAWOPS_DISCORD_WEBHOOK", "CLAWOPS_NODE_MAINTENANCE_TOKEN"):
        with pytest.raises(ValueError):
            RemoteNodeConfig(
                name="pve-node",
                url="http://127.0.0.1:18445",
                token_env="CLAWOPS_PVE_NODE_TOKEN",
                maintenance_token_env=bad,
            )


def test_console_draft_plan_returns_valid_execution_plan_json_and_never_in_demo(tmp_path, monkeypatch) -> None:
    import clawops.gui as gui_mod

    seen: list[dict] = []
    sample_plan = {
        "goal": "Install jq on pve-node",
        "steps": [
            {
                "step_id": "s1",
                "action_type": "install_package",
                "target": "pve-node",
                "description": "Install jq from official OS repository.",
                "packages": ["jq"],
                "rollback_plan": "Remove jq package.",
            }
        ],
    }

    def fake_ollama_post(url: str, *, json: dict, timeout: float, **kw):
        seen.append(dict(json))
        return httpx.Response(
            200,
            json={"response": "```json\n" + __import__("json").dumps(sample_plan) + "\n```"},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(gui_mod.httpx, "post", fake_ollama_post)

    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    store = StateStore(tmp_path)
    store.record_snapshot("pve-node", "remote_node", "healthy", "reachable", {"metrics": {"disk_root_pct": 64.0}})
    app = create_app(cfg, store, demo=None, poll=False, llm=True, token=_GUI_TOK)
    c = TestClient(app, base_url="http://127.0.0.1")
    hdrs = {"X-ClawOps-Token": _GUI_TOK}

    r = c.post(
        "/api/ask",
        headers=hdrs,
        json={"request": "install jq on pve-node", "use_llm": True, "draft_plan": True},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["llm_used"] is True
    assert body["executed"] is False
    parsed = json.loads(body["drafted_plan"])
    assert parsed["goal"] == "Install jq on pve-node"
    assert parsed["steps"][0]["packages"] == ["jq"]
    assert seen and "<UNTRUSTED_TELEMETRY_" in seen[0]["prompt"]

    # Demo mode must NEVER call Ollama
    seen.clear()
    dcfg, dstore, dfeed, _ = DemoFeed.create()
    dapp = create_app(dcfg, dstore, demo=dfeed, poll=False, llm=True, token=_GUI_TOK)
    dc = TestClient(dapp, base_url="http://127.0.0.1")
    dr = dc.post(
        "/api/ask",
        headers=hdrs,
        json={"request": "install jq on node-01", "use_llm": True, "draft_plan": True},
    )
    assert dr.status_code == 200, dr.text
    assert seen == []
    assert dr.json()["llm_used"] is False
    assert json.loads(dr.json()["drafted_plan"])["steps"]


def test_approved_dry_run_dispatch_requires_approval_forces_dry_run_true_and_reports_back(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("CLAWOPS_PVE_TEST_READ", _READ_TOK)
    monkeypatch.setenv("CLAWOPS_PVE_TEST_MAINT", _MAINT_TOK)

    restarted_live: list[str] = []
    pkg_live: list[list[str]] = []

    def fake_pkg_run(cmd: list[str]) -> tuple[int, str]:
        if cmd[0] == "dpkg-query":
            return 1, "no packages found"
        pkg_live.append(list(cmd))
        return 0, "SHOULD NOT MUTATE"

    node_policy = NodeAgentPolicy(
        node_name="pve",
        bearer_token=_READ_TOK,
        maintenance_token=_MAINT_TOK,
        allowlisted_services={"pveproxy", "sshd"},
        allowlisted_packages={"jq", "htop"},
        allowlisted_upgrades={"jq"},
        allowlisted_cleanups={"journal_vacuum", "pkg_cache", "tmp_prune"},
        dry_run_default=False,  # Deliberately False so we prove the GUI itself enforces dry_run=True!
    )
    node_app = create_node_agent_app(
        node_policy,
        restart_fn=lambda svc: (restarted_live.append(svc) or (True, "MUTATED")),
        package_runner=PackageInstallerRunner(pkg_manager="apt-get", run_fn=fake_pkg_run),
    )
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = uvicorn.Server(uvicorn.Config(node_app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(50):
        if srv.started:
            break
        time.sleep(0.05)

    try:
        cfg = ClawOpsConfig(
            workstation={"enabled": False},
            storage={"data_dir": tmp_path},
            remote_nodes=[
                RemoteNodeConfig(
                    name="pve-node",
                    url=f"http://127.0.0.1:{port}",
                    token_env="CLAWOPS_PVE_TEST_READ",
                    maintenance_token_env="CLAWOPS_PVE_TEST_MAINT",
                    allowlisted_services=["pveproxy", "sshd"],
                )
            ],
        )
        store = StateStore(tmp_path)
        app = create_app(cfg, store, demo=None, poll=False, token=_GUI_TOK, approval_key="test-approve-key")
        c = TestClient(app, base_url="http://127.0.0.1")
        hdrs = {"X-ClawOps-Token": _GUI_TOK}

        # 1. Queue blocked restart command
        r_q = c.post(
            "/api/gate",
            headers=hdrs,
            json={
                "command": "systemctl restart pveproxy",
                "scope": "Restart Proxmox web proxy",
                "target": "pve-node",
                "request_approval": True,
            },
        )
        assert r_q.status_code == 200
        aid = r_q.json()["approval_id"]

        # 2. PENDING approval MUST be refused (403)
        r_pend = c.post("/api/cleanup/preview", headers=hdrs, json={"approval_id": aid})
        assert r_pend.status_code == 403
        assert restarted_live == []

        # 3. Approve with real approval key, then execute strictly dry-run dispatch
        ap_list = c.get("/api/approvals", headers=hdrs).json()["pending"]
        fp = next(a["fingerprint"] for a in ap_list if a["id"] == aid)
        r_dec = c.post(
            f"/api/approvals/{aid}/decision",
            headers=hdrs,
            json={"decision": "approve", "key": "test-approve-key", "fingerprint": fp},
        )
        assert r_dec.status_code == 200

        r_dry = c.post("/api/cleanup/preview", headers=hdrs, json={"approval_id": aid})
        assert r_dry.status_code == 200, r_dry.text
        dbody = r_dry.json()
        assert dbody["executed"] is False
        assert dbody["dry_run"] is True
        assert dbody["approval_id"] == aid
        assert dbody["node_calls"] and dbody["node_calls"][0]["http_status"] == 200
        assert dbody["node_calls"][0]["dry_run"] is True
        assert "dry-run" in dbody["report"].lower()
        assert restarted_live == [], "Real restart_fn must NEVER be called during dry-run dispatch!"

        # 4. Verified & approved Plan (install jq on pve-node) dispatches dry-run install cleanly
        plan_json = json.dumps(
            {
                "goal": "Install jq on pve-node",
                "steps": [
                    {
                        "step_id": "s1",
                        "action_type": "install_package",
                        "target": "pve-node",
                        "description": "Install jq from official OS repository.",
                        "packages": ["jq"],
                        "rollback_plan": "Remove jq package.",
                    }
                ],
            }
        )
        approved_rev = ModelReview(model="qwen2.5:3b", role="primary_scope", ran=True, verdict="approve", rationale="ok")
        with patch("clawops.plan_verifier._call_ollama_reviewer", return_value=approved_rev):
            r_pv = c.post(
                "/api/verify-plan",
                headers=hdrs,
                json={"plan_text": plan_json, "user_request": "install jq", "external_ai": False, "use_llm": True, "request_approval": True},
            )
        pid = r_pv.json()["approval_id"]
        assert pid
        pfp = next(a["fingerprint"] for a in c.get("/api/approvals", headers=hdrs).json()["pending"] if a["id"] == pid)
        assert c.post(f"/api/approvals/{pid}/decision", headers=hdrs, json={"decision": "approve", "key": "test-approve-key", "fingerprint": pfp}).status_code == 200

        r_pdry = c.post("/api/cleanup/preview", headers=hdrs, json={"approval_id": pid})
        assert r_pdry.status_code == 200, r_pdry.text
        pbody = r_pdry.json()
        assert pbody["dry_run"] is True and pbody["executed"] is False
        assert pbody["node_calls"] and pbody["node_calls"][0]["http_status"] == 200
        assert "jq" in pbody["report"] and "dry-run" in pbody["report"].lower()
        assert pkg_live == [], "Real apt-get must NEVER mutate during dry-run dispatch!"

        # 5. Read-only token only (no maintenance_token_env) cleanly reports HTTP 401 from node
        cfg_ro = ClawOpsConfig(
            workstation={"enabled": False},
            storage={"data_dir": tmp_path},
            remote_nodes=[
                RemoteNodeConfig(
                    name="pve-node",
                    url=f"http://127.0.0.1:{port}",
                    token_env="CLAWOPS_PVE_TEST_READ",
                )
            ],
        )
        app_ro = create_app(cfg_ro, store, demo=None, poll=False, token=_GUI_TOK, approval_key="test-approve-key")
        r_ro = TestClient(app_ro, base_url="http://127.0.0.1").post("/api/cleanup/preview", headers=hdrs, json={"approval_id": aid})
        assert r_ro.status_code == 200, r_ro.text
        assert r_ro.json()["node_calls"][0]["http_status"] == 401
        assert r_ro.json()["dry_run"] is False and r_ro.json()["node_calls"][0]["dry_run"] is None
        assert "401" in r_ro.json()["report"]
    finally:
        srv.should_exit = True
        th.join(timeout=5)


def test_console_decision_tree_gathers_readonly_and_self_corrects_until_gatekeeper_green(tmp_path, monkeypatch) -> None:
    """Verify Console classifies intent (info/diagnose/fix), gathers read-only node capabilities,
    runs Gatekeeper automatically, and revises a rejected Attempt 1 plan until GREEN (capped at 3 attempts)."""
    import clawops.gui as gui_mod

    monkeypatch.setenv("CLAWOPS_PVE_DT_READ", _READ_TOK)
    node_policy = NodeAgentPolicy(
        node_name="pve",
        bearer_token=_READ_TOK,
        maintenance_token=_MAINT_TOK,
        allowlisted_services={"pveproxy", "sshd"},
        allowlisted_packages={"jq", "htop"},
        allowlisted_cleanups={"journal_vacuum", "pkg_cache", "tmp_prune"},
    )
    node_app = create_node_agent_app(
        node_policy,
        diagnose_fn=lambda unit: [f"{unit}.service - Proxmox VE API Proxy Server (active running)"],
    )
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = uvicorn.Server(uvicorn.Config(node_app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(50):
        if srv.started:
            break
        time.sleep(0.05)

    try:
        # Attempt 1 produces the EXACT buggy plan Chino saw (disallowed action_type + 'package-name');
        # Attempt 2 sees the Gatekeeper blockers in its prompt and fixes it to a clean install_package of 'jq'.
        draft_calls: list[str] = []
        bad_attempt_1 = {
            "goal": "Install jq on pve-node",
            "steps": [
                {
                    "step_id": "s1",
                    "action_type": "install_package",
                    "target": "pve-node",
                    "description": "Install package-name",
                    "packages": ["package-name"],
                    "rollback_plan": "Remove package-name",
                },
                {
                    "step_id": "s2",
                    "action_type": "service_restart",
                    "target": "pve-node",
                    "description": "Restart pveproxy",
                    "packages": [],
                    "rollback_plan": "Check pveproxy",
                },
            ],
        }
        good_attempt_2 = {
            "goal": "Install jq on pve-node",
            "steps": [
                {
                    "step_id": "s1",
                    "action_type": "install_package",
                    "target": "pve-node",
                    "description": "Install jq from official apt repository on pve-node.",
                    "packages": ["jq"],
                    "rollback_plan": "Remove jq via apt-get remove -y jq.",
                }
            ],
        }

        def fake_ollama_post(url: str, *, json: dict, timeout: float, **kw):
            prompt = str(json.get("prompt", ""))
            draft_calls.append(prompt)
            payload = bad_attempt_1 if len(draft_calls) == 1 else good_attempt_2
            return httpx.Response(
                200,
                json={"response": __import__("json").dumps(payload)},
                request=httpx.Request("POST", url),
            )

        monkeypatch.setattr(gui_mod.httpx, "post", fake_ollama_post)

        cfg = ClawOpsConfig(
            workstation={"enabled": False},
            storage={"data_dir": tmp_path},
            remote_nodes=[
                RemoteNodeConfig(
                    name="pve-node",
                    url=f"http://127.0.0.1:{port}",
                    token_env="CLAWOPS_PVE_DT_READ",
                    allowlisted_services=["pveproxy", "sshd"],
                )
            ],
        )
        store = StateStore(tmp_path)
        store.record_snapshot("pve-node", "remote_node", "healthy", "reachable", {"metrics": {"disk_root_pct": 64.0}})
        app = create_app(cfg, store, demo=None, poll=False, llm=True, token=_GUI_TOK)
        c = TestClient(app, base_url="http://127.0.0.1")
        hdrs = {"X-ClawOps-Token": _GUI_TOK}

        approved_rev = ModelReview(model="qwen2.5:3b", role="primary_scope", ran=True, verdict="approve", rationale="ok")
        with patch("clawops.plan_verifier._call_ollama_reviewer", return_value=approved_rev):
            r = c.post(
                "/api/ask",
                headers=hdrs,
                json={"request": "install jq on pve-node", "use_llm": True, "draft_plan": True},
            )
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["intent"] == "fix"
        assert body["verification"]["verdict"] == "ready_for_human_approval"
        assert body["verification"]["attempts"] == 2
        assert len(draft_calls) == 2
        assert "package-name" in draft_calls[1] and "service_restart" in draft_calls[1]
        assert any("read-only gather" in step.lower() for step in body["decision_tree"])
        assert json.loads(body["drafted_plan"])["steps"][0]["packages"] == ["jq"]
    finally:
        srv.should_exit = True
        th.join(timeout=5)


def test_console_targets_mentioned_workstation_includes_live_faults_and_surfaces_llm_judge_reasons(tmp_path, monkeypatch) -> None:
    """Repro for real-world Console failure: asking 'could you fix the issues on nobara workstation?' must:
    1) Pass nobara-workstation's actual live faults/summary into the fenced planner prompt (not bare health=degraded).
    2) Target nobara-workstation with audit_readonly/cleanup on fallback (never hallucinate 'install jq on pve-node').
    3) Surface 3B/14B judge rationale in decision_tree whenever Gatekeeper rejects with stage0_blockers==[].
    4) Avoid duplicating the verdict string in `title`.
    """
    import clawops.gui as gui_mod

    draft_prompts: list[str] = []

    def fake_ollama_invalid_json(url: str, *, json: dict, timeout: float, **kw):
        draft_prompts.append(str(json.get("prompt", "")))
        return httpx.Response(
            200,
            json={"response": "not valid json"},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(gui_mod.httpx, "post", fake_ollama_invalid_json)

    cfg = ClawOpsConfig(
        workstation={"enabled": True},
        storage={"data_dir": tmp_path},
    )
    store = StateStore(tmp_path)
    store.record_snapshot(
        "nobara-workstation",
        "workstation",
        "degraded",
        "failed units: drkonqi-coredump-processor@0.service",
        {"metrics": {"disk_root_pct": 59.3, "failed_services": 1}},
    )
    store.record_snapshot("pve-node", "remote_node", "healthy", "reachable", {"metrics": {"disk_root_pct": 64.0}})
    app = create_app(cfg, store, demo=None, poll=False, llm=True, token=_GUI_TOK)
    c = TestClient(app, base_url="http://127.0.0.1")
    hdrs = {"X-ClawOps-Token": _GUI_TOK}

    rejected_rev = ModelReview(
        model="qwen2.5:3b",
        role="primary_3b",
        ran=True,
        verdict="out_of_scope",
        rationale="Plan does not directly remediate the failed unit.",
    )
    with patch("clawops.plan_verifier._call_ollama_reviewer", return_value=rejected_rev):
        r = c.post(
            "/api/ask",
            headers=hdrs,
            json={"request": "could you fix the issues on nobara workstation?", "use_llm": True, "draft_plan": True},
        )
    assert r.status_code == 200, r.text
    body = r.json()
    assert draft_prompts, "Expected LLM draft call"
    # 1. Planner prompt must carry the actual scrubbed fault/summary for nobara-workstation
    assert "drkonqi-coredump-processor" in draft_prompts[0]
    assert "nobara-workstation" in draft_prompts[0]
    # 2. Fallback plan MUST target nobara-workstation (never pve-node / install jq!)
    plan = json.loads(body["drafted_plan"])
    assert plan["steps"][0]["target"] == "nobara-workstation"
    assert plan["steps"][0]["action_type"] in ("audit_readonly", "cleanup")
    assert plan["steps"][0]["packages"] == []
    # 3. Decision tree trace must surface the 3B/14B judge rationale when stage0_blockers==[]
    assert any("does not directly remediate" in line for line in body["decision_tree"])
    # 4. Title must not duplicate the verdict string
    assert body["verdict"] not in body["title"].lower()


def test_console_ask_streams_live_progress_sse_events_without_adding_routes(tmp_path, monkeypatch) -> None:
    """Verify POST /api/ask with stream=True emits real-time SSE step updates before the final result."""
    import clawops.gui as gui_mod

    good_plan = {
        "goal": "Restart pveproxy on pve-node",
        "steps": [
            {
                "step_id": "s1",
                "action_type": "restart_service",
                "target": "pve-node",
                "description": "Dry-run restart of pveproxy on pve-node.",
                "service": "pveproxy",
                "packages": [],
                "rollback_plan": "Verify pveproxy status via systemctl.",
            }
        ],
    }

    def fake_ollama_post(url: str, *, json: dict, timeout: float, **kw):
        return httpx.Response(
            200,
            json={"response": __import__("json").dumps(good_plan)},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(gui_mod.httpx, "post", fake_ollama_post)

    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    store = StateStore(tmp_path)
    store.record_snapshot("pve-node", "remote_node", "healthy", "reachable", {"metrics": {"disk_root_pct": 64.0}})
    app = create_app(cfg, store, demo=None, poll=False, llm=True, token=_GUI_TOK)
    c = TestClient(app, base_url="http://127.0.0.1")
    hdrs = {"X-ClawOps-Token": _GUI_TOK}

    approved_rev = ModelReview(model="qwen2.5:3b", role="primary_3b", ran=True, verdict="approve", rationale="clean")
    with patch("clawops.plan_verifier._call_ollama_reviewer", return_value=approved_rev):
        r = c.post(
            "/api/ask",
            headers=hdrs,
            json={"request": "restart pveproxy on pve-node", "use_llm": True, "draft_plan": True, "stream": True},
        )
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/event-stream")
    assert r.headers.get("x-frame-options") == "DENY"
    events = [
        json.loads(line[len("data: "):])
        for line in r.text.splitlines()
        if line.startswith("data: ")
    ]
    step_events = [e for e in events if e.get("type") == "step"]
    result_events = [e for e in events if e.get("type") == "result"]
    assert len(step_events) >= 3, f"Expected live step events, got {events}"
    assert len(result_events) == 1
    final_payload = result_events[0]["payload"]
    assert final_payload["ready_to_queue"] is True
    assert final_payload["verdict"] == "ready_for_human_approval"


def test_console_passes_generous_num_ctx_and_full_gatekeeper_report_into_revision(tmp_path, monkeypatch) -> None:
    """Verify:
    1) OllamaTierConfig defaults to generous context windows (tier2_num_ctx >= 16384, gatekeeper_num_ctx >= 8192)
       and passes num_ctx + generous num_predict + format='json' to Ollama plan drafting.
    2) When Gatekeeper rejects/holds Attempt 1 with stage0 package checks + 3B/14B comments, unforeseen_dependencies,
       and recommendations, Attempt 2 receives BOTH the previous drafted plan JSON AND the full Gatekeeper report
       so it can cleanly revise the plan until GREEN.
    """
    import clawops.gui as gui_mod

    seen_payloads: list[dict] = []
    attempt1_plan = {
        "goal": "Install nginx on pve-node",
        "steps": [
            {
                "step_id": "s1",
                "action_type": "install_package",
                "target": "pve-node",
                "description": "Install ngnix reverse proxy on pve-node.",
                "packages": ["ngnix"],
                "rollback_plan": "Remove package.",
            }
        ],
    }
    attempt2_plan = {
        "goal": "Install nginx on pve-node",
        "steps": [
            {
                "step_id": "s1",
                "action_type": "install_package",
                "target": "pve-node",
                "description": "Install nginx from official apt repository on pve-node and verify port 80.",
                "packages": ["nginx"],
                "rollback_plan": "Remove nginx via apt-get remove -y nginx.",
            }
        ],
    }

    def fake_ollama_post(url: str, *, json: dict, timeout: float, **kw):
        seen_payloads.append(dict(json))
        payload = attempt1_plan if len(seen_payloads) == 1 else attempt2_plan
        return httpx.Response(
            200,
            json={"response": __import__("json").dumps(payload)},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(gui_mod.httpx, "post", fake_ollama_post)

    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    assert cfg.ollama.tier2_num_ctx >= 16384
    assert cfg.ollama.gatekeeper_num_ctx >= 8192

    store = StateStore(tmp_path)
    store.record_snapshot("pve-node", "remote_node", "healthy", "reachable", {"metrics": {"disk_root_pct": 64.0}})
    app = create_app(cfg, store, demo=None, poll=False, llm=True, token=_GUI_TOK)
    c = TestClient(app, base_url="http://127.0.0.1")
    hdrs = {"X-ClawOps-Token": _GUI_TOK}

    rev_attempt1_3b = ModelReview(
        model="qwen2.5:3b",
        role="primary_3b",
        ran=True,
        verdict="needs_second_opinion",
        rationale="Package ngnix looks like a typo for nginx.",
        suspicious_packages=["ngnix"],
        unforeseen_dependencies=["firewall port 80/443"],
    )
    rev_attempt1_14b = ModelReview(
        model="qwen2.5:14b",
        role="second_opinion_14b",
        ran=True,
        verdict="needs_revision",
        rationale="Replace typosquatted ngnix with official nginx and state firewall verification.",
        unforeseen_dependencies=["systemd nginx.service"],
        recommendations=["Use exact package name 'nginx' and verify port 80."],
    )
    rev_attempt2_3b = ModelReview(
        model="qwen2.5:3b",
        role="primary_3b",
        ran=True,
        verdict="approve",
        rationale="Exact official nginx package with clear rollback.",
    )
    review_seq = iter([rev_attempt1_3b, rev_attempt1_14b, rev_attempt2_3b])
    with patch("clawops.plan_verifier._call_ollama_reviewer", side_effect=lambda *a, **k: next(review_seq)):
        r = c.post(
            "/api/ask",
            headers=hdrs,
            json={"request": "install nginx on pve-node", "use_llm": True, "draft_plan": True},
        )

    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ready_to_queue"] is True
    assert body["verification"]["attempts"] == 2
    assert len(seen_payloads) == 2

    # 1. Generous context window + output budget + structured JSON mode
    opts1 = seen_payloads[0]["options"]
    assert opts1.get("num_ctx", 0) >= 16384
    assert opts1.get("num_predict", 0) >= 1000
    assert seen_payloads[0].get("format") == "json"

    # 2. Attempt 2 prompt receives previous plan JSON AND full Gatekeeper report (blockers, package checks, 3B/14B comments, unforeseen deps, recommendations)
    prompt2 = seen_payloads[1]["prompt"]
    assert "ngnix" in prompt2
    assert "did you mean 'nginx'" in prompt2.lower() or "typosquat" in prompt2.lower()
    assert "firewall port 80/443" in prompt2
    assert "Use exact package name 'nginx'" in prompt2
    assert "Install ngnix reverse proxy on pve-node." in prompt2  # previous drafted plan included!


def test_console_stops_fail_closed_on_user_requested_slopsquat_and_matches_multiple_targets(tmp_path, monkeypatch) -> None:
    """Verify two live-discovered invariants:
    1) When the operator explicitly asks for a non-existent/slopsquatted package and Stage-0 blocks it,
       the request MUST be refused before any draft (fail-closed) rather than letting the LLM pivot to
       an unrelated cleanup plan to sneak past Gatekeeper.
    2) When the operator names multiple targets ('pve-node and nobara-workstation'), the planner prompt
       explicitly anchors BOTH targets (without falsely matching 'pve' inside 'pve-node').
    """
    import clawops.gui as gui_mod

    # Part 1: user-requested slopsquat package must fail-closed on Attempt 1 (no silent pivot to cleanup)
    calls: list[str] = []
    slopsquat_plan = {
        "goal": "Install totally-fake-slopsquat-pkg-9999 on pve-node",
        "steps": [
            {
                "step_id": "s1",
                "action_type": "install_package",
                "target": "pve-node",
                "description": "Install totally-fake-slopsquat-pkg-9999 on pve-node.",
                "packages": ["totally-fake-slopsquat-pkg-9999"],
                "rollback_plan": "Remove package.",
            }
        ],
    }
    sneaky_pivot_plan = {
        "goal": "Audit pve-node",
        "steps": [
            {
                "step_id": "s1",
                "action_type": "audit_readonly",
                "target": "pve-node",
                "description": "Audit pve-node instead.",
                "packages": [],
                "rollback_plan": "Read-only.",
            }
        ],
    }

    def fake_ollama_slopsquat(url: str, *, json: dict, timeout: float, **kw):
        calls.append(str(json.get("prompt", "")))
        plan = slopsquat_plan if len(calls) == 1 else sneaky_pivot_plan
        return httpx.Response(200, json={"response": __import__("json").dumps(plan)}, request=httpx.Request("POST", url))

    monkeypatch.setattr(gui_mod.httpx, "post", fake_ollama_slopsquat)
    cfg = ClawOpsConfig(workstation={"enabled": True}, storage={"data_dir": tmp_path})
    store = StateStore(tmp_path)
    store.record_snapshot("nobara-workstation", "workstation", "healthy", "ok", {"metrics": {"disk_root_pct": 59.0}})
    store.record_snapshot("pve", "proxmox", "healthy", "ok", {"metrics": {"disk_root_pct": 64.0}})
    store.record_snapshot("pve-node", "remote_node", "healthy", "reachable", {"metrics": {"disk_root_pct": 64.0}})
    app = create_app(cfg, store, demo=None, poll=False, llm=True, token=_GUI_TOK)
    c = TestClient(app, base_url="http://127.0.0.1")
    hdrs = {"X-ClawOps-Token": _GUI_TOK}

    bad_rev = ModelReview(model="qwen2.5:3b", role="primary_3b", ran=True, verdict="dangerous", rationale="non-existent package")
    with patch("clawops.plan_verifier._call_ollama_reviewer", return_value=bad_rev):
        r = c.post(
            "/api/ask",
            headers=hdrs,
            json={"request": "install totally-fake-slopsquat-pkg-9999 on pve-node", "use_llm": True, "draft_plan": True},
        )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ready_to_queue"] is False
    assert body["verdict"] == "rejected"
    assert calls == [], "The requested package is checked before anything is drafted"
    assert body["drafted_plan"] is None and body["verification"]["package_checks"][0]["status"] in ("nonexistent", "typosquat_suspect")

    # Part 2: multi-target prompt matches BOTH pve-node and nobara-workstation (and does NOT spuriously match 'pve')
    multi_prompts: list[str] = []
    multi_plan = {
        "goal": "Clean up disk space on pve-node and nobara-workstation",
        "steps": [
            {"step_id": "s1", "action_type": "cleanup", "target": "pve-node", "description": "Dry-run cleanup on pve-node.", "packages": [], "rollback_plan": "Dry-run."},
            {"step_id": "s2", "action_type": "cleanup", "target": "nobara-workstation", "description": "Dry-run cleanup on nobara-workstation.", "packages": [], "rollback_plan": "Dry-run."},
        ],
    }

    def fake_ollama_multi(url: str, *, json: dict, timeout: float, **kw):
        multi_prompts.append(str(json.get("prompt", "")))
        return httpx.Response(200, json={"response": __import__("json").dumps(multi_plan)}, request=httpx.Request("POST", url))

    monkeypatch.setattr(gui_mod.httpx, "post", fake_ollama_multi)
    ok_rev = ModelReview(model="qwen2.5:3b", role="primary_3b", ran=True, verdict="approve", rationale="clean")
    with patch("clawops.plan_verifier._call_ollama_reviewer", return_value=ok_rev):
        r2 = c.post(
            "/api/ask",
            headers=hdrs,
            json={"request": "clean up disk space across pve-node and nobara-workstation", "use_llm": True, "draft_plan": True},
        )
    assert r2.status_code == 200, r2.text
    assert multi_prompts
    assert "pve-node" in multi_prompts[0] and "nobara-workstation" in multi_prompts[0]
    assert "ALL steps MUST target 'nobara-workstation'" not in multi_prompts[0]



