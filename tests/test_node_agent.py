"""Tests for clawops-node remote Headscale VPS maintenance daemon."""

from fastapi.testclient import TestClient

from clawops.node_agent import NodeAgentPolicy, create_node_agent_app, is_safe_bind_address


def test_bind_address_restriction_enforces_loopback_or_headscale_cgnat() -> None:
    assert is_safe_bind_address("127.0.0.1") is True
    assert is_safe_bind_address("::1") is True
    assert is_safe_bind_address("100.64.0.10") is True  # privacy-ok
    assert is_safe_bind_address("100.127.255.1") is True  # privacy-ok
    assert is_safe_bind_address("0.0.0.0") is False
    assert is_safe_bind_address("8.8.8.8") is False
    assert is_safe_bind_address("192.168.1.10") is False  # privacy-ok


def test_node_agent_typed_api_enforces_auth_local_allowlist_and_zero_exec() -> None:
    restarted: list[str] = []
    policy = NodeAgentPolicy(
        node_name="vps-eu-1",
        allowlisted_services={"nginx"},
        allowlisted_upgrades={"canary-app"},
        bearer_token="test-node-secret",  # privacy-ok
    )
    app = create_node_agent_app(
        policy,
        diagnose_fn=lambda u: [f"unit {u} active on 100.64.1.9"],  # privacy-ok
        restart_fn=lambda s: (restarted.append(s) or True, f"restarted {s}"),
        upgrade_fn=lambda t, v: {"target": t, "to_version": v, "committed": True, "rolled_back": False},
    )
    headers = {"Authorization": "Bearer test-node-secret"}  # privacy-ok

    with TestClient(app) as client:
        # Missing token -> 401
        assert client.get("/v1/health").status_code == 401

        # Health OK
        h = client.get("/v1/health", headers=headers)
        assert h.status_code == 200
        assert h.json()["node"] == "vps-eu-1"

        # Diagnose allowlisted service redacts tailnet IP; non-allowlisted -> 403
        d_ok = client.get("/v1/diagnose", params={"unit": "nginx"}, headers=headers)
        assert d_ok.status_code == 200
        assert "100.64.1.9" not in d_ok.json()["lines"][0]  # privacy-ok
        assert "[REDACTED_TAILNET_IP]" in d_ok.json()["lines"][0]
        assert client.get("/v1/diagnose", params={"unit": "sshd"}, headers=headers).status_code == 403

        # Restart allowlisted vs non-allowlisted + shell injection attempt
        assert client.post("/v1/maintenance/restart", json={"service": "nginx"}, headers=headers).status_code == 200
        assert restarted == ["nginx"]
        assert client.post("/v1/maintenance/restart", json={"service": "postgres"}, headers=headers).status_code == 403
        assert client.post("/v1/maintenance/restart", json={"service": "nginx;rm -rf /"}, headers=headers).status_code == 400

        # Upgrade allowlisted vs non-allowlisted
        u_ok = client.post(
            "/v1/maintenance/upgrade",
            json={"target": "canary-app", "to_version": "v1.2"},
            headers=headers,
        )
        assert u_ok.status_code == 200 and u_ok.json()["committed"] is True
        assert (
            client.post(
                "/v1/maintenance/upgrade",
                json={"target": "kernel", "to_version": "6.99"},
                headers=headers,
            ).status_code
            == 403
        )

        # Verify ZERO /exec endpoint exists
        assert client.post("/v1/exec", json={"cmd": "id"}, headers=headers).status_code == 404
