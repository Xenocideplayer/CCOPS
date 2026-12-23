"""Red-team regression tests for clawops-node (clawops/node_agent.py).

Each test locks down a concrete bug reproduced live against clawops-node:
1. UpgradeRequest must accept and honor `dry_run=True` (never mutate the host when dry_run=True).
2. All maintenance request schemas must forbid extra/misspelled fields (`extra='forbid'`).
3. `dry_run_default=True` (CLAWOPS_NODE_DRY_RUN=1) must also block invoking custom `upgrade_fn`.
4. `rpm -q` multilib output must be newline-delimited (`%{VERSION}-%{RELEASE}\\n`) so two
   installed arches never glue together into a corrupt version string.
5. `CleanupRequest.actions` must be bounded (`max_length=16`) to prevent huge-list DoS.
6. Control characters (`\\r`, `\\n`, `\\x00`) in service/package/target/version inputs must be
   refused (`400`) instead of silently accepted via `.strip()`.
7. FastAPI `422` validation errors must return fixed text and never echo offending input/secrets.
8. Non-normalized maintenance paths (`//v1/maintenance/restart`) must still require the
   maintenance token (`401`), and `apt-get` normal install/upgrade commands must NOT pass
   `--allow-downgrades` (only rollback may downgrade).
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from clawops.node_agent import NodeAgentPolicy, PackageInstallerRunner, create_node_agent_app

_READ_TOK = "test-read-token-1234567890abcdef"  # privacy-ok
_MAINT_TOK = "test-maint-token-fedcba0987654321"  # privacy-ok


def _make_app(*, dry_run_default: bool = False, run_fn=None, upgrade_fn=None):
    pol = NodeAgentPolicy(
        node_name="rt-node",
        bearer_token=_READ_TOK,
        maintenance_token=_MAINT_TOK,
        allowlisted_services={"nginx"},
        allowlisted_packages={"jq", "htop"},
        allowlisted_upgrades={"jq", "canary-app"},
        allowlisted_cleanups={"tmp_prune"},
        dry_run_default=dry_run_default,
    )
    runner = PackageInstallerRunner(pkg_manager="dnf", run_fn=run_fn) if run_fn else None
    app = create_node_agent_app(pol, package_runner=runner, upgrade_fn=upgrade_fn)
    return TestClient(app)


def test_rt1_upgrade_honors_explicit_dry_run_true_and_never_mutates() -> None:
    calls: list[list[str]] = []

    def spy(cmd: list[str]) -> tuple[int, str]:
        calls.append(list(cmd))
        if cmd[0] == "rpm":
            return 0, "1.8.1-3.fc44\n"
        return 0, "MUTATED"

    client = _make_app(dry_run_default=False, run_fn=spy)
    r = client.post(
        "/v1/maintenance/upgrade",
        headers={"Authorization": f"Bearer {_MAINT_TOK}"},
        json={"target": "jq", "to_version": "latest", "dry_run": True},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["dry_run"] is True
    assert body["committed"] is False
    assert all(c[0] != "dnf" for c in calls), f"dnf was invoked despite dry_run=True: {calls}"


def test_rt2_unknown_or_misspelled_fields_are_refused_with_422_and_no_echo() -> None:
    calls: list[list[str]] = []
    client = _make_app(dry_run_default=False, run_fn=lambda c: (calls.append(list(c)) or (0, "1.8.1-3.fc44\n")))

    # Misspelled 'version' instead of 'to_version' must be rejected, not silently run 'latest'
    r = client.post(
        "/v1/maintenance/upgrade",
        headers={"Authorization": f"Bearer {_MAINT_TOK}"},
        json={"target": "jq", "version": "1.8.999"},
    )
    assert r.status_code == 422
    assert calls == []

    # Validation error must NEVER echo offending input / secrets back in the 422 response
    secret_val = "sk-testsecretvalue9876543210"  # privacy-ok
    r2 = client.post(
        "/v1/maintenance/install",
        headers={"Authorization": f"Bearer {_MAINT_TOK}"},
        json={"package": {"leak": secret_val}},
    )
    assert r2.status_code == 422
    assert secret_val not in r2.text


def test_rt3_dry_run_default_blocks_custom_upgrade_fn_execution() -> None:
    invoked: list[tuple[str, str]] = []
    client = _make_app(
        dry_run_default=True,
        upgrade_fn=lambda t, v: (invoked.append((t, v)) or {"committed": True}),
    )
    r = client.post(
        "/v1/maintenance/upgrade",
        headers={"Authorization": f"Bearer {_MAINT_TOK}"},
        json={"target": "canary-app", "to_version": "v2.0.0"},
    )
    assert r.status_code == 200
    assert invoked == [], "upgrade_fn must not execute when dry_run_default=True"
    assert r.json()["dry_run"] is True
    assert r.json()["committed"] is False


def test_rt4_rpm_multilib_query_does_not_glue_two_versions_together() -> None:
    seen_cmds: list[list[str]] = []

    def fake_rpm(cmd: list[str]) -> tuple[int, str]:
        seen_cmds.append(list(cmd))
        # Simulate multilib RPM installed for both x86_64 and i686
        qf = cmd[cmd.index("--qf") + 1]
        if qf.endswith("\n"):
            return 0, "1.56.1-2.fc44\n1.56.1-2.fc44\n"
        return 0, "1.56.1-2.fc441.56.1-2.fc44"

    runner = PackageInstallerRunner(pkg_manager="dnf", run_fn=fake_rpm)
    state, ver = runner.query_package_state("NetworkManager-libnm")
    assert state == "installed"
    assert ver == "1.56.1-2.fc44"

    # Conflicting multilib versions must report distinct 'multi_version' state rather than guessing
    def fake_rpm_conflict(cmd: list[str]) -> tuple[int, str]:
        return 0, "1.56.1-2.fc44\n1.55.0-1.fc44\n"

    runner2 = PackageInstallerRunner(pkg_manager="dnf", run_fn=fake_rpm_conflict)
    assert runner2.query_package_state("NetworkManager-libnm") == ("multi_version", None)


def test_rt5_cleanup_actions_list_is_bounded() -> None:
    client = _make_app(dry_run_default=True)
    r = client.post(
        "/v1/maintenance/cleanup",
        headers={"Authorization": f"Bearer {_MAINT_TOK}"},
        json={"actions": ["tmp_prune"] * 200, "dry_run": True},
    )
    assert r.status_code == 422


def test_rt6_control_chars_in_service_package_target_or_version_are_rejected() -> None:
    client = _make_app(dry_run_default=True)
    hdrs = {"Authorization": f"Bearer {_MAINT_TOK}"}
    assert client.post("/v1/maintenance/restart", headers=hdrs, json={"service": "nginx\r\n", "dry_run": True}).status_code == 400
    assert client.post("/v1/maintenance/install", headers=hdrs, json={"package": "jq\n", "dry_run": True}).status_code == 400
    assert client.post("/v1/maintenance/upgrade", headers=hdrs, json={"target": "jq\n", "to_version": "latest", "dry_run": True}).status_code == 400
    assert client.post("/v1/maintenance/upgrade", headers=hdrs, json={"target": "jq", "to_version": "latest\r\n", "dry_run": True}).status_code == 400


def test_rt7_double_slash_maintenance_path_requires_maintenance_token() -> None:
    client = _make_app(dry_run_default=True)
    for path in ("/v1//maintenance/restart", "//v1/maintenance/restart"):
        r = client.post(
            path,
            headers={"Authorization": f"Bearer {_READ_TOK}"},
            json={"service": "nginx", "dry_run": True},
        )
        assert r.status_code == 401


def test_rt8_apt_normal_upgrade_never_passes_allow_downgrades() -> None:
    runner = PackageInstallerRunner(pkg_manager="apt-get", run_fn=lambda _: (0, ""))
    cmd = runner._install_cmd("jq", to_version="1.7-1")
    assert "--allow-downgrades" not in cmd
    # Rollback to a known prior installed version MAY still pass --allow-downgrades
    rb = runner._rollback_cmd("jq", "installed", "1.6-1")
    assert rb is not None and "--allow-downgrades" in rb


def test_rt9_dpkg_multiarch_query_does_not_glue_versions_and_fails_closed_on_conflict() -> None:
    def fake_dpkg(cmd: list[str]) -> tuple[int, str]:
        f_arg = next(a for a in cmd if a.startswith("-f="))
        if f_arg.endswith("\n"):
            return 0, "install ok installed|2.39-0ubuntu8\ninstall ok installed|2.39-0ubuntu8\n"
        return 0, "install ok installed|2.39-0ubuntu8install ok installed|2.39-0ubuntu8"

    runner = PackageInstallerRunner(pkg_manager="apt-get", run_fn=fake_dpkg)
    assert runner.query_package_state("libc6") == ("installed", "2.39-0ubuntu8")

    def fake_dpkg_conflict(cmd: list[str]) -> tuple[int, str]:
        return 0, "install ok installed|2.39-0ubuntu8\ninstall ok installed|2.38-0ubuntu1\n"

    runner2 = PackageInstallerRunner(pkg_manager="apt-get", run_fn=fake_dpkg_conflict)
    assert runner2.query_package_state("libc6") == ("multi_version", None)


def test_rt10_rpm_query_preserves_epoch_when_present_and_strips_none_epoch() -> None:
    def fake_rpm_epoched(cmd: list[str]) -> tuple[int, str]:
        qf = cmd[cmd.index("--qf") + 1]
        if "%{EPOCH}" in qf:
            return 0, "3:11.8.8-3.fc44\n"
        return 0, "11.8.8-3.fc44\n"

    runner = PackageInstallerRunner(pkg_manager="dnf", run_fn=fake_rpm_epoched)
    assert runner.query_package_state("mariadb-common") == ("installed", "3:11.8.8-3.fc44")

    def fake_rpm_no_epoch(cmd: list[str]) -> tuple[int, str]:
        return 0, "(none):1.8.1-3.fc44\n"

    runner2 = PackageInstallerRunner(pkg_manager="dnf", run_fn=fake_rpm_no_epoch)
    assert runner2.query_package_state("jq") == ("installed", "1.8.1-3.fc44")


def test_rt11_double_dot_in_package_name_is_rejected() -> None:
    pol = NodeAgentPolicy(
        node_name="rt-node",
        bearer_token=_READ_TOK,
        maintenance_token=_MAINT_TOK,
        allowlisted_packages={"foo..bar"},
        dry_run_default=True,
    )
    client = TestClient(create_node_agent_app(pol))
    r = client.post(
        "/v1/maintenance/install",
        headers={"Authorization": f"Bearer {_MAINT_TOK}"},
        json={"package": "foo..bar", "dry_run": True},
    )
    assert r.status_code == 400


def test_rt12_callback_exceptions_return_clean_redacted_500_without_crashing() -> None:
    secret = "ghp_SuperSecretTokenValue1234567890"  # privacy-ok

    def boom_diag(_unit: str) -> list[str]:
        raise RuntimeError(f"failed with {secret}")

    def boom_restart(_svc: str) -> tuple[bool, str]:
        raise RuntimeError(f"restart blew up token={secret}")

    pol = NodeAgentPolicy(
        node_name="rt-node",
        bearer_token=_READ_TOK,
        maintenance_token=_MAINT_TOK,
        allowlisted_services={"nginx"},
        dry_run_default=False,
    )
    client = TestClient(
        create_node_agent_app(pol, diagnose_fn=boom_diag, restart_fn=boom_restart),
        raise_server_exceptions=False,
    )
    r_diag = client.get("/v1/diagnose?unit=nginx", headers={"Authorization": f"Bearer {_READ_TOK}"})
    assert r_diag.status_code == 500
    assert r_diag.headers["content-type"].startswith("application/json")
    assert secret not in r_diag.text

    r_rst = client.post(
        "/v1/maintenance/restart",
        headers={"Authorization": f"Bearer {_MAINT_TOK}"},
        json={"service": "nginx", "dry_run": False},
    )
    assert r_rst.status_code == 500
    assert r_rst.headers["content-type"].startswith("application/json")
    assert secret not in r_rst.text


def test_rt13_slow_chunked_post_times_out_and_frees_concurrency_slots() -> None:
    import socket
    import threading
    import time
    import httpx
    import uvicorn

    pol = NodeAgentPolicy(
        node_name="rt-node",
        bearer_token=_READ_TOK,
        maintenance_token=_MAINT_TOK,
        allowlisted_packages={"jq"},
        dry_run_default=True,
    )
    app = create_node_agent_app(pol, body_read_timeout_s=0.4)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(50):
        if srv.started:
            break
        time.sleep(0.05)
    held: list[socket.socket] = []
    try:
        for _ in range(8):
            sk = socket.create_connection(("127.0.0.1", port), timeout=2)
            sk.sendall(
                (
                    f"POST /v1/maintenance/install HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Bearer {_MAINT_TOK}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Transfer-Encoding: chunked\r\n\r\n"
                    f"1\r\n{{\r\n"
                ).encode()
            )
            held.append(sk)
        time.sleep(0.9)
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=3.0, trust_env=False) as c:
            r = c.get("/v1/health", headers={"Authorization": f"Bearer {_READ_TOK}"})
        assert r.status_code == 200, f"Server stayed starved after slow-body timeout: {r.status_code}"
    finally:
        for sk in held:
            try:
                sk.close()
            except OSError:
                pass
        srv.should_exit = True
        t.join(timeout=5)


def test_rt14_main_rejects_invalid_port_and_normalizes_service_suffix(monkeypatch) -> None:
    import pytest
    import clawops.node_agent as na

    # Patch uvicorn.run BEFORE invalid-port calls so a regression fails fast instead of hanging.
    monkeypatch.setattr(na.uvicorn, "run", lambda *a, **k: pytest.fail("uvicorn.run called on invalid port"))
    monkeypatch.setenv("CLAWOPS_NODE_TOKEN", _READ_TOK)
    monkeypatch.setenv("CLAWOPS_NODE_BIND", "127.0.0.1")
    for bad_port in ("0", "70000", "notanumber"):
        monkeypatch.setenv("CLAWOPS_NODE_PORT", bad_port)
        with pytest.raises(SystemExit):
            na.main()

    captured: list[NodeAgentPolicy] = []
    monkeypatch.setenv("CLAWOPS_NODE_PORT", "18445")
    monkeypatch.setenv("CLAWOPS_NODE_SERVICES", "nginx.service, caddy.service")
    orig_create = na.create_node_agent_app

    def spy_create(policy=None, **kw):
        captured.append(policy)
        return orig_create(policy, **kw)

    monkeypatch.setattr(na, "create_node_agent_app", spy_create)
    monkeypatch.setattr(na.uvicorn, "run", lambda *a, **k: None)
    na.main()
    assert captured and captured[0].allowlisted_services == {"nginx", "caddy"}


def test_rt15_epoched_pinned_upgrades_work_for_dnf_and_apt_while_blocking_downgrades() -> None:
    hdrs = {"Authorization": f"Bearer {_MAINT_TOK}"}

    # --- DNF epoched upgrade ---
    dnf_state = {"ver": "2:1.26.0-1.fc44"}
    dnf_cmds: list[list[str]] = []

    def fake_dnf(cmd: list[str]) -> tuple[int, str]:
        dnf_cmds.append(list(cmd))
        if cmd[0] == "rpm":
            return 0, f"{dnf_state['ver']}\n"
        if cmd[:3] == ["dnf", "install", "-y"]:
            target = cmd[3]
            dnf_state["ver"] = target.split("-", 1)[1]
            return 0, "ok"
        return 1, "unexpected"

    pol_dnf = NodeAgentPolicy(
        node_name="rt-node",
        bearer_token=_READ_TOK,
        maintenance_token=_MAINT_TOK,
        allowlisted_packages={"mariadb"},
        allowlisted_upgrades={"mariadb"},
    )
    c_dnf = TestClient(create_node_agent_app(pol_dnf, package_runner=PackageInstallerRunner(pkg_manager="dnf", run_fn=fake_dnf)))

    # Missing epoch counts as epoch 0 < epoch 2 -> refused with 409 before dnf runs
    r_no_epoch = c_dnf.post("/v1/maintenance/upgrade", headers=hdrs, json={"target": "mariadb", "to_version": "1.28.0-1.fc44"})
    assert r_no_epoch.status_code == 409
    assert all(c[0] != "dnf" for c in dnf_cmds)

    # Explicit matching epoch upgrade succeeds
    r_up = c_dnf.post("/v1/maintenance/upgrade", headers=hdrs, json={"target": "mariadb", "to_version": "2:1.28.0-1.fc44"})
    assert r_up.status_code == 200, r_up.text
    assert r_up.json()["committed"] is True
    assert r_up.json()["installed_version"] == "2:1.28.0-1.fc44"
    assert ["dnf", "install", "-y", "mariadb-2:1.28.0-1.fc44"] in dnf_cmds

    # Higher epoch with smaller upstream succeeds
    r_epoch_bump = c_dnf.post("/v1/maintenance/upgrade", headers=hdrs, json={"target": "mariadb", "to_version": "3:1.0.0-1.fc44"})
    assert r_epoch_bump.status_code == 200, r_epoch_bump.text
    assert r_epoch_bump.json()["installed_version"] == "3:1.0.0-1.fc44"

    # Lower epoch is refused as downgrade
    r_down = c_dnf.post("/v1/maintenance/upgrade", headers=hdrs, json={"target": "mariadb", "to_version": "2:9.9.9-1.fc44"})
    assert r_down.status_code == 409

    # Malformed epoch tokens are rejected with 400
    for bad in (":1.0", "2:", "2:3:1.0", "a:1.0", "-1:1.0", "2:-rf", "2:1..0", "2:1.0@foo"):
        assert c_dnf.post("/v1/maintenance/upgrade", headers=hdrs, json={"target": "mariadb", "to_version": bad}).status_code == 400, bad

    # --- APT epoched upgrade ---
    apt_state = {"ver": "2:9.1.0-1ubuntu1"}
    apt_cmds: list[list[str]] = []

    def fake_apt(cmd: list[str]) -> tuple[int, str]:
        apt_cmds.append(list(cmd))
        if cmd[0] == "dpkg-query":
            return 0, f"install ok installed|{apt_state['ver']}\n"
        if cmd[:3] == ["apt-get", "install", "-y"]:
            apt_state["ver"] = cmd[3].split("=", 1)[1]
            return 0, "ok"
        return 1, "unexpected"

    pol_apt = NodeAgentPolicy(
        node_name="rt-node",
        bearer_token=_READ_TOK,
        maintenance_token=_MAINT_TOK,
        allowlisted_packages={"vim"},
        allowlisted_upgrades={"vim"},
    )
    c_apt = TestClient(create_node_agent_app(pol_apt, package_runner=PackageInstallerRunner(pkg_manager="apt-get", run_fn=fake_apt)))

    assert c_apt.post("/v1/maintenance/upgrade", headers=hdrs, json={"target": "vim", "to_version": "9.2.0-1ubuntu1"}).status_code == 409
    r_apt_up = c_apt.post("/v1/maintenance/upgrade", headers=hdrs, json={"target": "vim", "to_version": "2:9.1.2-1ubuntu1"})
    assert r_apt_up.status_code == 200, r_apt_up.text
    assert r_apt_up.json()["committed"] is True
    assert ["apt-get", "install", "-y", "vim=2:9.1.2-1ubuntu1"] in apt_cmds


def test_rt16_package_queries_parse_stdout_only_and_ignore_stderr_warnings(monkeypatch) -> None:
    import subprocess
    import clawops.node_agent as na

    def fake_rpm_warn(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, stdout="(none):1.8.1-3.fc44\n", stderr="warning: rpmdb lock note\n")

    monkeypatch.setattr(na.subprocess, "run", fake_rpm_warn)
    assert PackageInstallerRunner(pkg_manager="dnf").query_package_state("jq") == ("installed", "1.8.1-3.fc44")

    def fake_dpkg_warn(cmd, **kw):
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="install ok installed|2.39-0ubuntu8\n",
            stderr="dpkg-query: warning: parsing file '/var/lib/dpkg/status'\n",
        )

    monkeypatch.setattr(na.subprocess, "run", fake_dpkg_warn)
    assert PackageInstallerRunner(pkg_manager="apt-get").query_package_state("libc6") == ("installed", "2.39-0ubuntu8")

    def fake_dpkg_absent(cmd, **kw):
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout="",
            stderr="dpkg-query: no packages found matching nonexistent\n",
        )

    monkeypatch.setattr(na.subprocess, "run", fake_dpkg_absent)
    assert PackageInstallerRunner(pkg_manager="apt-get").query_package_state("nonexistent") == ("absent", None)


def test_rt17_multi_version_refuses_before_apply_and_installonly_added_version_commits() -> None:
    # Case 1: Multiple versions already installed (e.g. 2 kernels) -> refuse cleanly before APPLY
    calls_pre: list[list[str]] = []

    def fake_two_kernels(cmd: list[str]) -> tuple[int, str]:
        calls_pre.append(list(cmd))
        if cmd[0] == "rpm":
            return 0, "(none):6.12.1-200.fc44\n(none):6.12.5-200.fc44\n"
        return 0, "SHOULD NOT RUN"

    r_pre = PackageInstallerRunner(pkg_manager="dnf", run_fn=fake_two_kernels).install_or_upgrade("kernel")
    assert r_pre["committed"] is False
    assert r_pre["previous_state"] == "multi_version"
    assert "APPLY" not in r_pre["timeline"]
    assert all(c[0] != "dnf" for c in calls_pre)

    # Case 2: Single version installed before APPLY; dnf install adds a second version (installonly) -> commit, no downgrade!
    versions = ["(none):6.12.5-200.fc44"]
    calls_add: list[list[str]] = []

    def fake_installonly(cmd: list[str]) -> tuple[int, str]:
        calls_add.append(list(cmd))
        if cmd[0] == "rpm":
            return 0, "\n".join(versions) + "\n"
        if cmd[:3] == ["dnf", "install", "-y"]:
            versions.append("(none):6.12.8-200.fc44")
            return 0, "installed"
        return 0, "unexpected"

    r_add = PackageInstallerRunner(pkg_manager="dnf", run_fn=fake_installonly).install_or_upgrade("kernel")
    assert r_add["committed"] is True
    assert r_add["rolled_back"] is False
    assert r_add["installed_version"] == "6.12.8-200.fc44"
    assert all(c[:2] != ["dnf", "downgrade"] for c in calls_add)


def test_rt18_dry_run_flags_would_refuse_when_prior_state_is_unknown_or_multi_version() -> None:
    r_unk = PackageInstallerRunner(
        pkg_manager="dnf",
        run_fn=lambda cmd: (127, "rpm missing"),
    ).install_or_upgrade("jq", dry_run=True)
    assert r_unk["dry_run"] is True
    assert r_unk["previous_state"] == "unknown"
    assert r_unk["would_refuse"] is True
    assert "would refuse" in r_unk["reason"].lower()

    r_multi = PackageInstallerRunner(
        pkg_manager="dnf",
        run_fn=lambda cmd: (0, "(none):6.12.1-200.fc44\n(none):6.12.5-200.fc44\n"),
    ).install_or_upgrade("kernel", dry_run=True)
    assert r_multi["dry_run"] is True
    assert r_multi["previous_state"] == "multi_version"
    assert r_multi["would_refuse"] is True
    assert "would refuse" in r_multi["reason"].lower()
