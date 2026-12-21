"""Tests for clawops-node remote Headscale VPS maintenance daemon."""

from fastapi.testclient import TestClient

from clawops.node_agent import (
    NodeAgentPolicy,
    PackageInstallerRunner,
    create_node_agent_app,
    is_lan_or_tailnet_bind_address,
    is_safe_bind_address,
)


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


def test_package_installer_runner_installs_verifies_and_rolls_back_on_failure() -> None:
    installed: dict[str, str] = {}
    commands_seen: list[list[str]] = []

    def fake_run(cmd: list[str]) -> tuple[int, str]:
        commands_seen.append(cmd)
        if cmd[:2] == ["rpm", "-q"]:
            pkg = cmd[-1]
            return (0, installed[pkg]) if pkg in installed else (1, "not installed")
        if cmd[:3] == ["dnf", "install", "-y"]:
            installed[cmd[-1]] = "1.0-1.fc44"
            return 0, "installed"
        if cmd[:3] == ["dnf", "remove", "-y"]:
            installed.pop(cmd[-1], None)
            return 0, "removed"
        return 1, "unknown"

    runner = PackageInstallerRunner(pkg_manager="dnf", run_fn=fake_run)

    # 1. Dry-run makes zero mutations
    dry = runner.install_or_upgrade("htop", dry_run=True)
    assert dry["dry_run"] is True
    assert "htop" not in installed

    # 2. Clean install commits and verifies
    ok = runner.install_or_upgrade("htop")
    assert ok["committed"] is True
    assert ok["installed_version"] == "1.0-1.fc44"
    assert ok["timeline"] == ["PREFLIGHT", "RECORD_STATE", "APPLY", "VERIFY", "COMMIT"]

    # 3. Failed post-install verification automatically rolls back newly installed package
    rb = runner.install_or_upgrade("jq", verify_fn=lambda _: False)
    assert rb["committed"] is False
    assert rb["rolled_back"] is True
    assert "jq" not in installed
    assert rb["timeline"] == ["PREFLIGHT", "RECORD_STATE", "APPLY", "VERIFY", "ROLLBACK"]

    # 4. API endpoint enforces auth, local allowlisted_packages & rejects shell-injection names
    app = create_node_agent_app(
        NodeAgentPolicy(
            allowlisted_packages={"htop", "jq"},
            bearer_token="test-pkg-token-123456",  # privacy-ok
        ),
        package_runner=runner,
    )
    pkg_headers = {"Authorization": "Bearer test-pkg-token-123456"}  # privacy-ok
    with TestClient(app) as client:
        assert client.post("/v1/maintenance/install", json={"package": "jq", "dry_run": True}).status_code == 401
        assert (
            client.post(
                "/v1/maintenance/install",
                json={"package": "jq", "dry_run": True},
                headers=pkg_headers,
            ).status_code
            == 200
        )
        assert (
            client.post("/v1/maintenance/install", json={"package": "nmap"}, headers=pkg_headers).status_code
            == 403
        )
        assert (
            client.post(
                "/v1/maintenance/install",
                json={"package": "jq;rm -rf /"},
                headers=pkg_headers,
            ).status_code
            == 400
        )

    # 5. Non-dry-run install failure returns HTTP 500 with structured rollback body
    fail_runner = PackageInstallerRunner(
        pkg_manager="dnf",
        run_fn=lambda cmd: (1, "not installed") if cmd[0] == "rpm" else (1, "mirror error"),
    )
    fail_app = create_node_agent_app(
        NodeAgentPolicy(allowlisted_packages={"htop"}, bearer_token="test-pkg-token-123456"),  # privacy-ok
        package_runner=fail_runner,
    )
    with TestClient(fail_app) as client:
        resp = client.post("/v1/maintenance/install", json={"package": "htop"}, headers=pkg_headers)
        assert resp.status_code == 500
        assert resp.json()["committed"] is False


def test_package_installer_detects_broken_service_config_and_rolls_back() -> None:
    """Real-world broken-config update test: upgrading nginx when `nginx -t` fails must
    automatically downgrade back to the previous working version and return HTTP 500."""
    pkgs = {"nginx": "1.24.0"}
    cmds: list[list[str]] = []

    def fake_apt(cmd: list[str]) -> tuple[int, str]:
        cmds.append(cmd)
        if cmd[0] == "dpkg-query":
            p = cmd[-1]
            return (0, f"install ok installed|{pkgs[p]}") if p in pkgs else (1, "no packages found")
        if cmd[:2] == ["apt-get", "install"]:
            spec = cmd[-1]
            p, v = spec.split("=", 1) if "=" in spec else (spec, "1.26.0")
            pkgs[p] = v
            return 0, "installed"
        if cmd == ["nginx", "-t"]:
            return (0, "syntax ok") if pkgs["nginx"] == "1.24.0" else (1, "nginx: [emerg] syntax error")
        return 0, "ok"

    app = create_node_agent_app(
        NodeAgentPolicy(
            node_name="edge-vps",
            allowlisted_packages={"nginx"},
            allowlisted_upgrades={"nginx"},
            bearer_token="test-cfg-token-123456",  # privacy-ok
        ),
        package_runner=PackageInstallerRunner(pkg_manager="apt-get", run_fn=fake_apt),
    )
    hdr = {"Authorization": "Bearer test-cfg-token-123456"}  # privacy-ok
    with TestClient(app) as client:
        r = client.post("/v1/maintenance/upgrade", json={"target": "nginx", "to_version": "1.26.0"}, headers=hdr)
    assert r.status_code == 500
    body = r.json()
    assert body["committed"] is False
    assert body["rolled_back"] is True
    assert body["timeline"] == ["PREFLIGHT", "RECORD_STATE", "APPLY", "VERIFY", "ROLLBACK"]
    assert "nginx -t" in body["reason"]
    assert pkgs["nginx"] == "1.24.0"
    assert any("nginx=1.24.0" in c for c in cmds)

    assert is_lan_or_tailnet_bind_address("192.168.1.50") is True  # privacy-ok
    assert is_lan_or_tailnet_bind_address("0.0.0.0") is False


def test_redteam_r3_node_agent_maintenance_token_split_and_downgrade_refusal() -> None:
    """Round-3 regression:
    - When maintenance_token is configured, the read-only bearer_token can call /v1/health and
      /v1/diagnose, but gets 401 on /v1/maintenance/* while maintenance_token works on both.
    - /v1/maintenance/upgrade refuses explicit version downgrades with HTTP 409.
    """
    read_tok = "read-only-token-123456"  # privacy-ok
    maint_tok = "maint-only-token-987654"  # privacy-ok
    read_hdr = {"Authorization": f"Bearer {read_tok}"}
    maint_hdr = {"Authorization": f"Bearer {maint_tok}"}

    pkgs = {"htop": "3.2.0"}

    def fake_apt(cmd: list[str]) -> tuple[int, str]:
        if cmd[0] == "dpkg-query":
            return 0, f"install ok installed|{pkgs['htop']}"
        if cmd[:2] == ["apt-get", "install"]:
            pkgs["htop"] = cmd[-1].split("=", 1)[1]
            return 0, "ok"
        return 0, "ok"

    app = create_node_agent_app(
        NodeAgentPolicy(
            node_name="vps-split",
            allowlisted_services={"nginx"},
            allowlisted_packages={"htop"},
            allowlisted_upgrades={"htop"},
            bearer_token=read_tok,
            maintenance_token=maint_tok,
        ),
        diagnose_fn=lambda u: [f"{u} ok"],
        restart_fn=lambda s: (True, f"restarted {s}"),
        package_runner=PackageInstallerRunner(pkg_manager="apt-get", run_fn=fake_apt),
    )

    with TestClient(app) as client:
        # Read token allowed for read endpoints, blocked (401) for maintenance endpoints
        assert client.get("/v1/health", headers=read_hdr).status_code == 200
        assert client.get("/v1/diagnose", params={"unit": "nginx"}, headers=read_hdr).status_code == 200
        assert client.post("/v1/maintenance/restart", json={"service": "nginx"}, headers=read_hdr).status_code == 401
        assert client.post("/v1/maintenance/install", json={"package": "htop", "dry_run": True}, headers=read_hdr).status_code == 401
        assert client.post("/v1/maintenance/upgrade", json={"target": "htop", "to_version": "3.3.0"}, headers=read_hdr).status_code == 401

        # Maintenance token works on both read and maintenance endpoints
        assert client.get("/v1/health", headers=maint_hdr).status_code == 200
        assert client.post("/v1/maintenance/restart", json={"service": "nginx"}, headers=maint_hdr).status_code == 200

        # Explicit downgrade 3.2.0 -> 1.0.0 is refused with 409 Conflict
        r_down = client.post("/v1/maintenance/upgrade", json={"target": "htop", "to_version": "1.0.0"}, headers=maint_hdr)
        assert r_down.status_code == 409
        assert pkgs["htop"] == "3.2.0"

        # Forward upgrade 3.2.0 -> 3.3.0 succeeds
        r_up = client.post("/v1/maintenance/upgrade", json={"target": "htop", "to_version": "3.3.0"}, headers=maint_hdr)
        assert r_up.status_code == 200
        assert pkgs["htop"] == "3.3.0"
