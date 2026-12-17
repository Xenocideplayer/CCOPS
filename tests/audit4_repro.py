"""Audit 4 repros: clawops/node_agent.py and deploy/systemd/clawops-node.service.

Oracle: the real FastAPI app driven over the real ASGI stack (TestClient) and the real
unit file. Each test FAILS (RED) until fixed. See docs/AUDIT_LOG.md rows N1-N6.
"""
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import clawops.node_agent as na
from clawops.node_agent import NodeAgentPolicy, create_node_agent_app

ROOT = Path(__file__).resolve().parent.parent
TOKEN = "test-token-not-real"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def authed_client(**kw):
    app = create_node_agent_app(
        NodeAgentPolicy(bearer_token=TOKEN),
        restart_fn=lambda s: (True, "ok"),
        **kw,
    )
    return TestClient(app, raise_server_exceptions=False)


# N1: node_agent.py:103-104 skips auth when no token is configured, and main() (:210)
# turns an unset CLAWOPS_NODE_TOKEN into None. The service then restarts services for anyone
# who can reach the port. Must fail closed: refuse to build/serve without a token.
def test_n1_app_without_token_does_not_accept_unauthenticated_restart():
    calls = []
    try:
        app = create_node_agent_app(NodeAgentPolicy(), restart_fn=lambda s: (calls.append(s) or (True, "ok")))
    except Exception:
        return  # refusing to construct without a token is a valid fix
    r = TestClient(app, raise_server_exceptions=False).post("/v1/maintenance/restart", json={"service": "nginx"})
    assert r.status_code == 401 and not calls


def test_n1b_main_refuses_to_serve_without_token(monkeypatch):
    served = []
    monkeypatch.setattr(na.uvicorn, "run", lambda *a, **k: served.append(k))
    monkeypatch.delenv("CLAWOPS_NODE_TOKEN", raising=False)
    monkeypatch.setenv("CLAWOPS_NODE_BIND", "127.0.0.1")
    try:
        na.main()
    except SystemExit:
        pass
    assert not served, "main() started serving with no auth token"


# N2: node_agent.py:106 hmac.compare_digest on str raises TypeError for non-ASCII input -> HTTP 500.
def test_n2_non_ascii_authorization_is_401_not_500():
    r = authed_client().post(
        "/v1/maintenance/restart",
        json={"service": "nginx"},
        headers={"Authorization": "Bearer caf\xe9".encode("latin-1")},
    )
    assert r.status_code == 401


# N3: node_agent.py:24,168 reuse the unit-name regex for to_version, so option-like and
# path-like values reach the upgrade runner.
@pytest.mark.parametrize("version", ["--force", "-rf", "..", "a@b"])
def test_n3_upgrade_version_rejects_option_and_path_like_values(version):
    r = authed_client().post(
        "/v1/maintenance/upgrade", json={"target": "canary-app", "to_version": version}, headers=AUTH
    )
    assert r.status_code == 400, f"{version!r} -> {r.status_code}"


def test_n3b_guard_normal_versions_still_accepted():  # GREEN guard: the N3 fix must not over-block
    for version in ("1.0.3", "v2", "2026.12.17-rc1"):
        r = authed_client().post(
            "/v1/maintenance/upgrade", json={"target": "canary-app", "to_version": version}, headers=AUTH
        )
        assert r.status_code == 200, version


# N4: FastAPI's /docs, /redoc and /openapi.json are served without auth.
@pytest.mark.parametrize("path", ["/openapi.json", "/docs", "/redoc"])
def test_n4_schema_and_docs_not_served_unauthenticated(path):
    assert authed_client().get(path).status_code in (401, 404)


# N5: no audit trail of mutations (restart/upgrade) on the node.
def test_n5_restart_is_logged(caplog):
    with caplog.at_level(logging.INFO):
        r = authed_client().post("/v1/maintenance/restart", json={"service": "nginx"}, headers=AUTH)
    assert r.status_code == 200
    assert any("nginx" in rec.getMessage() and "restart" in rec.getMessage().lower() for rec in caplog.records)


# N6: the unit runs as root with only four hardening directives.
@pytest.mark.parametrize("directive", [
    "CapabilityBoundingSet=",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "RestrictAddressFamilies=",
    "LockPersonality=yes",
])
def test_n6_systemd_unit_hardening(directive):
    unit = (ROOT / "deploy" / "systemd" / "clawops-node.service").read_text()
    assert directive in unit, directive
