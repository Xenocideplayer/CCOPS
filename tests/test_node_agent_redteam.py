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

    # Conflicting multilib versions must fail closed as 'unknown' rather than guessing
    def fake_rpm_conflict(cmd: list[str]) -> tuple[int, str]:
        return 0, "1.56.1-2.fc44\n1.55.0-1.fc44\n"

    runner2 = PackageInstallerRunner(pkg_manager="dnf", run_fn=fake_rpm_conflict)
    assert runner2.query_package_state("NetworkManager-libnm") == ("unknown", None)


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
