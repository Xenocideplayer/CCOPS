"""Tests for NVIDIA OpenShell policy validity (including Headscale) and zero-LLM idle collector."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.collector import CollectorEngine
from clawops.config import default_mock_config
from clawops.store import StateStore
from clawops.triage.worker import Tier1TriageWorker

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = REPO_ROOT / "openshell" / "policy.yaml"
LOCKDOWN_POLICY_PATH = REPO_ROOT / "openshell" / "policy-wan2-lockdown.yaml"
HEADSCALE_POLICY_PATH = REPO_ROOT / "openshell" / "policy-headscale.yaml"


def test_all_openshell_policies_pass_real_cli_lint() -> None:
    openshell_bin = shutil.which("openshell")
    if not openshell_bin:
        pytest.skip("openshell CLI not installed")
    for path in (POLICY_PATH, LOCKDOWN_POLICY_PATH, HEADSCALE_POLICY_PATH):
        proc = subprocess.run(
            [openshell_bin, "policy", "lint", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"openshell policy lint failed ({path}): {proc.stdout}\n{proc.stderr}"


def test_openshell_policies_enforce_least_privilege_and_headscale_cgnat() -> None:
    policy = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    assert policy["version"] == 1
    all_paths = set(policy["filesystem_policy"]["read_only"]) | set(
        policy["filesystem_policy"]["read_write"]
    )
    for forbidden in ("/etc/shadow", "/etc", "/root", "/home"):
        assert forbidden not in all_paths

    for pol_key in ("idrac_readonly", "unifi_readonly"):
        for ep in policy["network_policies"][pol_key]["endpoints"]:
            assert ep["enforcement"] == "enforce"
            for rule in ep["rules"]:
                assert rule["allow"]["method"] == "GET"

    lockdown = yaml.safe_load(LOCKDOWN_POLICY_PATH.read_text(encoding="utf-8"))
    allowed_posts = [
        rule["allow"]["path"]
        for ep in lockdown["network_policies"]["proxmox_canary_lockdown"]["endpoints"]
        for rule in ep["rules"]
        if rule["allow"]["method"] == "POST"
    ]
    assert "/canary/deploy" not in allowed_posts
    assert "/canary/rollback" in allowed_posts

    hs = yaml.safe_load(HEADSCALE_POLICY_PATH.read_text(encoding="utf-8"))
    for key in ("headscale_readonly", "vps_node_maintenance"):
        for ep in hs["network_policies"][key]["endpoints"]:
            assert ep["allowed_ips"] == ["100.64.0.0/10"]


class _StaticAdapter:
    def __init__(self, health: TargetHealth) -> None:
        self._health = health

    def poll(self) -> TargetHealth:
        return self._health


def test_collector_makes_zero_llm_calls_when_healthy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = default_mock_config(data_dir=tmp_path / "state")
    store = StateStore(cfg.storage.data_dir)
    worker = Tier1TriageWorker(cfg.ollama)
    engine = CollectorEngine(cfg, store, triage_worker=worker)

    monkeypatch.setattr(
        engine,
        "_build_adapters",
        lambda: [
            _StaticAdapter(TargetHealth(target_id="r730-node1", source="proxmox", status=HealthStatus.HEALTHY, summary="ok")),
            _StaticAdapter(TargetHealth(target_id="r710-idrac6", source="idrac", status=HealthStatus.HEALTHY, summary="ok")),
        ],
    )
    report = engine.poll_once(enable_llm_triage=True)
    assert len(report.snapshots) == 2
    assert report.incidents_created == 0
    assert report.llm_calls_made == 0
    assert report.lockdown_triggered is False


def test_collector_triggers_openshell_lockdown_on_ups_battery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = default_mock_config(data_dir=tmp_path / "state")
    store = StateStore(cfg.storage.data_dir)
    worker = Tier1TriageWorker(cfg.ollama)
    lockdowns: list[str] = []
    engine = CollectorEngine(
        cfg,
        store,
        triage_worker=worker,
        lockdown_fn=lambda reason: (lockdowns.append(reason) or True),
    )

    monkeypatch.setattr(
        engine,
        "_build_adapters",
        lambda: [
            _StaticAdapter(
                TargetHealth(
                    target_id="rack-ups",
                    source="ups",
                    status=HealthStatus.DEGRADED,
                    summary="UPS ON BATTERY",
                    metrics={"on_battery": True},
                )
            )
        ],
    )
    first = engine.poll_once(enable_llm_triage=False)
    assert first.lockdown_triggered is True
    assert lockdowns == ["ups:rack-ups:on_battery"]

    # Second consecutive cycle while still on battery does not spam policy reloads
    second = engine.poll_once(enable_llm_triage=False)
    assert second.lockdown_triggered is True
    assert len(lockdowns) == 1
