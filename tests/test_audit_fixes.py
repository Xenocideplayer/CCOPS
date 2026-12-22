"""Regression tests for bugs found by the independent audits of the GUI/setup/approvals work."""

from __future__ import annotations

import socket
import threading
import time

import pytest
import yaml
from click.testing import CliRunner
from fastapi.testclient import TestClient

from clawops import discovery
from clawops.approvals import ApprovalQueue
from clawops.cli import main as cli_main
from clawops.config import ClawOpsConfig
from clawops.doctor import _endpoint
from clawops.gui import create_app
from clawops.store import StateStore

H = {"X-ClawOps-Token": "t" * 32, "Content-Type": "application/json"}


def test_subcommand_help_and_doctor_work_without_any_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CLAWOPS_CONFIG", raising=False)
    for cmd in (["doctor", "--help"], ["tui", "--help"], ["approvals", "--help"]):
        r = CliRunner().invoke(cli_main, cmd)
        assert r.exit_code == 0 and "Usage" in r.output, cmd
    r = CliRunner().invoke(cli_main, ["doctor"])
    assert r.exit_code == 1 and "[FAIL] config" in r.output and "clawops setup" in r.output


def test_doctor_names_the_file_it_read(tmp_path):
    p = tmp_path / "mine.yaml"
    p.write_text(yaml.safe_dump({"workstation": {"enabled": True}, "storage": {"data_dir": str(tmp_path / "d")}}), encoding="utf-8")
    r = CliRunner().invoke(cli_main, ["--config", str(p), "doctor", "--offline"])
    assert "mine.yaml" in r.output


def test_reachability_uses_the_scheme_port():
    assert _endpoint("https://192.0.2.5/", 80) == ("192.0.2.5", 443)
    assert _endpoint("http://192.0.2.5/", 443) == ("192.0.2.5", 80)
    assert _endpoint("https://192.0.2.5:8006", 80) == ("192.0.2.5", 8006)
    assert _endpoint("192.0.2.5", 8006) == ("192.0.2.5", 8006)


def sel(kind_entry, section, name):
    dev = discovery.Device(id=name, ip="192.0.2.9", hostname="", kind="x", label="x", vendor="", confidence="high",
                           ports=[], evidence=[], name=name, section=section, entry=kind_entry, needs=[], notes=[])
    return discovery.Selection(dev, name)


def test_two_devices_cannot_share_a_name():
    a = sel({"name": "box", "host": "192.0.2.1", "probes": [{"kind": "tcp", "port": 22}]}, "generic_targets", "box")
    b = sel({"name": "box", "host": "192.0.2.2", "probes": [{"kind": "tcp", "port": 22}]}, "generic_targets", "box")
    with pytest.raises(ValueError, match="both named"):
        discovery.build_config([a, b])


def test_merge_renames_across_sections_and_dedupes_by_address():
    existing = {"proxmox_targets": [{"name": "nas", "url": "https://192.0.2.5:8006", "node": "n"}],
                "ups": {"enabled": False, "name": "u", "ups_spec": "u@x"}}
    new = {"mode": "live", "generic_targets": [
        {"name": "nas", "host": "192.0.2.20", "probes": [{"kind": "tcp", "port": 445}]},
        {"name": "other-name", "host": "192.0.2.5", "probes": [{"kind": "tcp", "port": 22}]}],
        "ups": {"enabled": True, "name": "rack", "ups_spec": "ups@192.0.2.30"}}
    merged, added, skipped = discovery.merge_config(existing, new)
    names = [e["name"] for k in ("proxmox_targets", "generic_targets") for e in merged.get(k, [])]
    assert names == ["nas", "nas-2"]                       # unique across sections
    assert "generic_targets:other-name" in skipped         # same host as the Proxmox box, under another name
    assert merged["ups"]["enabled"] is True                # a disabled UPS no longer blocks a real one
    ClawOpsConfig.model_validate(merged)


def test_gate_request_approval_reports_bad_input_cleanly(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump({"workstation": {"enabled": False}, "storage": {"data_dir": str(tmp_path / "d")}}), encoding="utf-8")
    r = CliRunner().invoke(cli_main, ["--config", str(p), "gate", "rm -rf /x", "--scope", "s", "--no-llm",
                                      "--request-approval", "--target", "n" * 200])
    assert r.exception is None or isinstance(r.exception, SystemExit)
    assert "Could not queue" in r.output


def test_approvals_doctor_check_is_read_only(tmp_path):
    from clawops.doctor import run_checks
    from pathlib import Path
    config = ClawOpsConfig.model_validate({"workstation": {"enabled": False}, "storage": {"data_dir": str(tmp_path)}})
    store = StateStore(tmp_path)
    run_checks(config, config_source="x", policy=Path("none"), reach=False, env={})
    with store._connect() as conn:
        assert conn.execute("SELECT 1 FROM sqlite_master WHERE name='approvals'").fetchone() is None
    assert store.recent_actions() == []


def test_a_dripping_device_cannot_hold_the_scan(monkeypatch):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def drip():
        conn, _ = srv.accept()
        conn.recv(1024)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
        while not stop.is_set():
            try:
                conn.sendall(b"x")
            except OSError:
                return
            time.sleep(0.2)
    threading.Thread(target=drip, daemon=True).start()
    monkeypatch.setattr(discovery, "PEEK_DEADLINE_S", 1.0)
    t0 = time.monotonic()
    info, _ = discovery.http_peek("127.0.0.1", port, timeout=2.0)
    stop.set()
    srv.close()
    assert time.monotonic() - t0 < 4 and info.get("status") == "200"


def test_hostile_title_does_not_stall_the_parser():
    t0 = time.perf_counter()
    discovery._TITLE.search(("<title>" * 9362)[:4096])
    assert time.perf_counter() - t0 < 0.2


def test_wrong_keys_on_one_request_do_not_lock_out_another(tmp_path):
    config = ClawOpsConfig.model_validate({"workstation": {"enabled": False}, "storage": {"data_dir": str(tmp_path)}})
    store = StateStore(tmp_path)
    q = ApprovalQueue(store, config)
    a = q.request("rm -rf /a", "s", "n", "dangerous", "fail_closed")
    b = q.request("rm -rf /b", "s", "n", "dangerous", "fail_closed")
    app = create_app(config, store, poll=False, token="t" * 32, approval_key="goodkey1")  # privacy-ok
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        for _ in range(6):
            c.post(f"/api/approvals/{a['id']}/decision", headers=H,
                   json={"decision": "approve", "key": "bad", "fingerprint": a["fingerprint"]})
        # wrong keys on one request never block the operator, and the right key is never turned away
        assert c.post(f"/api/approvals/{a['id']}/decision", headers=H,
                      json={"decision": "approve", "key": "goodkey1", "fingerprint": a["fingerprint"]}).status_code == 200  # privacy-ok
        assert c.post(f"/api/approvals/{b['id']}/decision", headers=H,
                      json={"decision": "approve", "key": "goodkey1", "fingerprint": b["fingerprint"]}).status_code == 200  # privacy-ok


def test_listing_cannot_be_forged_with_newlines(tmp_path):
    config = ClawOpsConfig.model_validate({"workstation": {"enabled": False}, "storage": {"data_dir": str(tmp_path)}})
    q = ApprovalQueue(StateStore(tmp_path), config)
    with pytest.raises(Exception):                           # a newline could forge extra lines in the listing: never queued
        q.request("ls\n  why:     routine\nrm -rf /srv", "s", "n", "dangerous", "fail_closed")
    with pytest.raises(Exception):                           # nor in the scope or target
        q.request("ls", "s\nwhy: routine", "n", "dangerous", "fail_closed")
    a = q.request("ls", "s why: routine", "n", "dangerous", "fail_closed")
    assert "\n" not in a["scope"]
