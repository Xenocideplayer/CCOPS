"""Tests for scripts/disposable-homelab-lab.py. Podman is never started here."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "disposable-homelab-lab.py"


@pytest.fixture()
def lab():
    spec = importlib.util.spec_from_file_location("disposable_homelab_lab", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_container_is_locked_down(lab) -> None:
    args = lab._podman_run_args("c1", "sha256:abc")
    for flag in ("--rm", "--read-only", "--network=none", "--pull=never", "--cap-drop=ALL",
                 "--security-opt=no-new-privileges", "--pids-limit=256", "--memory=512m"):
        assert flag in args and args.index(flag) < args.index("sha256:abc")


def test_only_known_images_are_used_and_by_id(lab, monkeypatch) -> None:
    monkeypatch.setattr(lab.shutil, "which", lambda name: "podman")
    monkeypatch.setattr(lab, "_run", lambda cmd: (0, "docker.io/evil/thing:latest sha256:bad", ""))
    assert lab._pick_podman_image() is None
    listing = "docker.io/evil/thing:latest sha256:bad\ndocker.io/library/python:3.12-slim sha256:good"
    monkeypatch.setattr(lab, "_run", lambda cmd: (0, listing, ""))
    assert lab._pick_podman_image() == ("docker.io/library/python:3.12-slim", "sha256:good")


def test_stderr_is_kept_out_of_stdout(lab, monkeypatch) -> None:
    monkeypatch.setattr(lab.subprocess, "run",
                        lambda *a, **k: SimpleNamespace(returncode=0, stdout="out\n", stderr="WARN something\n"))
    assert lab._run(["podman", "ps"]) == (0, "out", "WARN something")


def test_cleanup_check_runs_the_real_clawops_code(lab, monkeypatch) -> None:
    calls = []
    real = lab.execute_local_cleanup_action
    monkeypatch.setattr(lab, "execute_local_cleanup_action",
                        lambda *a, **k: calls.append(k["dry_run"]) or real(*a, **k))
    passed, summary = lab.run_cleanup_check()
    assert passed, summary
    assert calls == [True, False]


def test_report_labels_mocks_and_missing_image_fails(lab, monkeypatch, capsys, tmp_path) -> None:
    monkeypatch.setattr(lab, "_pick_podman_image", lambda: None)
    res = lab.run_disposable_lab(use_llm=False, record_dir=tmp_path)
    by_name = {s["scenario"]: s for s in res["scenarios"]}
    assert res["all_passed"] is False and by_name["disposable_container_boot"]["passed"] is False
    assert all(s["passed"] for name, s in by_name.items() if name != "disposable_container_boot"), by_name
    mocks = {name for name, s in by_name.items() if s["kind"] == "MOCK"}
    assert mocks == {"broken_config_upgrade_auto_rollback", "mock_proxmox_wan2_ups_deferral_and_rollback",
                     "mock_vlan_and_port_management_gate"}
    assert "[MOCK] broken_config_upgrade_auto_rollback" in capsys.readouterr().out
    assert "| `MOCK` |" in (tmp_path / "disposable-lab-report.md").read_text(encoding="utf-8")
