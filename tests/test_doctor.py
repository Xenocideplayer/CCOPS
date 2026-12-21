from __future__ import annotations

import json
import sys
import socket
from pathlib import Path

import yaml
from click.testing import CliRunner

from clawops.cli import main as cli_main
from clawops.config import ClawOpsConfig
from clawops.doctor import run_checks

POLICY = Path("nonexistent-policy.yaml")


def cfg(tmp_path, **kw):
    return ClawOpsConfig.model_validate({"workstation": {"enabled": False}, "storage": {"data_dir": str(tmp_path)}, **kw})


def by_name(checks):
    return {c.name: c for c in checks}


def test_empty_config_fails_with_the_fix(tmp_path):
    c = by_name(run_checks(cfg(tmp_path), config_source="x", policy=POLICY, reach=False, env={}))
    assert c["targets"].level == "fail" and "clawops setup" in c["targets"].fix


def test_missing_credentials_are_named_but_values_never_shown(tmp_path):
    config = cfg(tmp_path, idrac_targets=[{"name": "b1", "url": "https://192.0.2.10", "username_env": "CLAWOPS_U1", "password_env": "CLAWOPS_P1"}])
    c = by_name(run_checks(config, config_source="x", policy=POLICY, reach=False, env={"CLAWOPS_U1": "admin"}))
    assert c["credentials"].level == "fail" and "CLAWOPS_P1" in c["credentials"].detail and "CLAWOPS_U1" not in c["credentials"].detail
    c = by_name(run_checks(config, config_source="x", policy=POLICY, reach=False, env={"CLAWOPS_U1": "hunter2-secret", "CLAWOPS_P1": "pw-secret-value"}))
    assert c["credentials"].level == "ok"
    assert "hunter2" not in str([x.as_dict() for x in c.values()]) and "pw-secret" not in str([x.as_dict() for x in c.values()])


def test_reachability_reports_which_device_does_not_answer(tmp_path):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    up = srv.getsockname()[1]
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    down = dead.getsockname()[1]
    dead.close()
    try:
        config = cfg(tmp_path, generic_targets=[
            {"name": "alive", "host": "127.0.0.1", "probes": [{"kind": "tcp", "port": up}]},
            {"name": "gone", "host": "127.0.0.1", "probes": [{"kind": "tcp", "port": down}]}])
        c = by_name(run_checks(config, config_source="x", policy=POLICY, timeout=0.5, env={}))
        assert c["reachability"].level == "warn" and "gone" in c["reachability"].detail and "alive" not in c["reachability"].detail
        c = by_name(run_checks(cfg(tmp_path, generic_targets=[config.generic_targets[0].model_dump()]),
                               config_source="x", policy=POLICY, timeout=0.5, env={}))
        assert c["reachability"].level == "ok"
    finally:
        srv.close()


def test_optional_tools_warn_but_do_not_fail(tmp_path, monkeypatch):
    monkeypatch.setattr("clawops.doctor.safe_which", lambda _n: None)
    config = cfg(tmp_path, generic_targets=[{"name": "n", "host": "127.0.0.1", "probes": [{"kind": "tcp", "port": 9}]}])
    checks = run_checks(config, config_source="x", policy=POLICY, reach=False, env={})
    c = by_name(checks)
    assert c["podman"].level == c["ollama"].level == c["openshell_policy_lint"].level == "warn"
    assert not [x for x in checks if x.level == "fail"]


def test_ipmi_target_needs_ipmitool(tmp_path, monkeypatch):
    monkeypatch.setattr("clawops.doctor.safe_which", lambda _n: None)
    config = cfg(tmp_path, idrac_targets=[{"name": "old", "transport": "ipmi", "ipmitool_host": "192.0.2.12"}])
    assert by_name(run_checks(config, config_source="x", policy=POLICY, reach=False, env={"BMC_USER": "u", "BMC_PASS": "p"}))["ipmitool"].level == "fail"


def test_unwritable_store_is_a_failure(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    config = cfg(tmp_path)
    config.storage.data_dir = blocker / "sub"
    assert by_name(run_checks(config, config_source="x", policy=POLICY, reach=False, env={}))["sqlite_wal_store"].level == "fail"


def test_cli_json_and_exit_codes(tmp_path):
    path = tmp_path / "c.yaml"
    path.write_text(yaml.safe_dump({"workstation": {"enabled": False}, "storage": {"data_dir": str(tmp_path / "d")}}), encoding="utf-8")
    r = CliRunner().invoke(cli_main, ["--config", str(path), "doctor", "--offline", "--json"])
    assert r.exit_code == 1
    assert any(i["name"] == "targets" and i["level"] == "fail" for i in json.loads(r.output))
    path.write_text(yaml.safe_dump({"workstation": {"enabled": True}, "storage": {"data_dir": str(tmp_path / "d")}}), encoding="utf-8")
    r = CliRunner().invoke(cli_main, ["--config", str(path), "doctor", "--offline"])
    if sys.platform.startswith("linux"):
        assert r.exit_code == 0, r.output
        assert "Ready" in r.output and "[OK  ] config" in r.output
    else:                                                    # the workstation check reads Linux tools: not a target here
        assert r.exit_code == 1 and "workstation" in r.output and "cannot work on this computer" in r.output
