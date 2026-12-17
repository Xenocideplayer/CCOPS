"""Audit 7 repros: PR 3 (feat/p1-local-hardware-ready): PackageInstallerRunner, /v1/maintenance/install,
LAN bind. Oracle: the real runner and the real FastAPI app; the package manager is replaced only
through the runner's own `run_fn` seam, with outputs modelled on the real tools.
Each test FAILS (RED) until fixed. See docs/AUDIT_LOG.md rows R1-R5.
"""
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

import clawops.node_agent as na
from clawops.node_agent import NodeAgentPolicy, PackageInstallerRunner, create_node_agent_app

TOKEN = "test-token-not-real"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def app_for(runner, **policy):
    pol = NodeAgentPolicy(
        bearer_token=TOKEN,
        allowlisted_packages={"htop"},
        allowlisted_upgrades={"htop"},
        **policy,
    )
    return TestClient(create_node_agent_app(pol, package_runner=runner), raise_server_exceptions=False)


# R1: the new CLAWOPS_NODE_ALLOW_LAN_BIND opt-in lets the root package installer listen on a
# private LAN address, but a missing CLAWOPS_NODE_TOKEN still means "no auth" (N1). Plain HTTP
# on a LAN with no token must be refused at startup.
def test_r1_lan_bind_without_token_is_refused(monkeypatch):
    served = []
    monkeypatch.setattr(na.uvicorn, "run", lambda *a, **k: served.append(k))
    monkeypatch.delenv("CLAWOPS_NODE_TOKEN", raising=False)
    monkeypatch.setenv("CLAWOPS_NODE_BIND", "10.0.0.5")  # privacy-ok
    monkeypatch.setenv("CLAWOPS_NODE_ALLOW_LAN_BIND", "1")
    try:
        na.main()
    except SystemExit:
        pass
    assert not served, "installer endpoint served on a LAN address with no auth token"


# R2: install_or_upgrade treats ANY failed version query (rc 127: tool missing, rpm DB locked,
# timeout) as "not installed". If the install then fails, the rollback is `dnf remove -y <pkg>`,
# which uninstalls a package that was present (and its dependents).
def test_r2_failed_version_query_never_triggers_removal():
    cmds = []

    def run(cmd):
        cmds.append(cmd)
        if cmd[0] == "rpm":
            return 127, "rpm: database busy"  # query FAILED, package state unknown
        if cmd[:2] == ["dnf", "install"]:
            return 1, "mirror unreachable"
        return 0, ""

    PackageInstallerRunner(pkg_manager="dnf", run_fn=run).install_or_upgrade("htop")
    assert not [c for c in cmds if c[:2] == ["dnf", "remove"]], f"destructive rollback issued: {cmds}"


# R3: apk's `apk info -e <pkg>` prints the package NAME, which query_installed_version returns as
# the "version"; the rollback then runs `apk add htop=htop`, which cannot work.
def test_r3_apk_rollback_does_not_use_package_name_as_version():
    cmds = []

    def run(cmd):
        cmds.append(cmd)
        if cmd[:3] == ["apk", "info", "-e"]:
            return 0, "htop"  # real output when installed
        if cmd[:2] == ["apk", "add"] and len(cmds) == 2:
            return 1, "ERROR: unable to select packages"
        return 0, ""

    PackageInstallerRunner(pkg_manager="apk", run_fn=run).install_or_upgrade("htop")
    assert not [c for c in cmds if "htop=htop" in c], f"nonsense rollback: {cmds}"


# R4: two simultaneous install requests run package-manager commands concurrently (no lock);
# dnf/apt hold a global lock, so one request fails and may roll back the other's work.
def test_r4_installs_are_serialized():
    state = {"now": 0, "max": 0}
    lock = threading.Lock()

    def run(cmd):
        with lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
        time.sleep(0.15)
        with lock:
            state["now"] -= 1
        if cmd[0] == "dpkg-query":
            return 0, "install ok installed|1.0"
        return 0, "ok"

    client = app_for(PackageInstallerRunner(pkg_manager="apt-get", run_fn=run))
    with ThreadPoolExecutor(2) as ex:
        list(ex.map(lambda _: client.post("/v1/maintenance/install", json={"package": "htop"}, headers=AUTH), range(2)))
    assert state["max"] == 1, f"{state['max']} package-manager commands ran at once"


# R5: /v1/maintenance/upgrade validates `to_version` but the package path ignores it, so a request
# for version 1.0.0 installs "latest" and reports success.
def test_r5_upgrade_to_specific_version_is_honoured_or_rejected():
    cmds = []

    def run(cmd):
        cmds.append(cmd)
        if cmd[0] == "dpkg-query":
            return 0, "install ok installed|3.0.0"
        return 0, "ok"

    client = app_for(PackageInstallerRunner(pkg_manager="apt-get", run_fn=run))
    r = client.post("/v1/maintenance/upgrade", json={"target": "htop", "to_version": "1.0.0"}, headers=AUTH)
    honoured = any("1.0.0" in part for c in cmds for part in c)
    assert honoured or r.status_code in (400, 409, 422), f"version silently ignored: {r.status_code} {cmds}"
