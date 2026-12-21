"""Contract tests for the shared fleet view: every front end must agree with the terminal dashboard."""

from __future__ import annotations

import shutil

import pytest

from clawops import fleetview
from clawops.demo.data import SCENARIOS, demo_readings, sample_config, scenario_flags
from clawops.store import StateStore
from clawops.tui import Fleet, _health, discord_preview, answer


@pytest.fixture()
def seeded(tmp_path):
    def make(scenario: str):
        directory = tmp_path / scenario
        directory.mkdir()
        config = sample_config(directory)
        store = StateStore(directory)
        demo_readings(store, *scenario_flags(scenario))
        return config, store
    return make


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_fleetview_health_matches_the_terminal_dashboard(seeded, scenario):
    config, store = seeded(scenario)
    fleet = Fleet.read(config, store)
    view = fleetview.read(config, store)
    assert [n.health for n in view.nodes] == [_health(config, fleet, r) for r in fleet.rows]
    assert [n.id for n in view.nodes] == [r["target_id"] for r in fleet.rows]
    assert (view.wan, view.power, view.battery, view.holds) == (fleet.wan, fleet.power, fleet.battery, fleet.holds())
    assert sum(view.counts[k] for k in fleetview.HEALTH_ORDER) == len(view.nodes)


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_chat_and_cards_describe_the_same_fleet(seeded, scenario):
    config, store = seeded(scenario)
    fleet = Fleet.read(config, store)
    view = fleetview.read(config, store)
    groups = answer(config, store, fleet, "status")["groups"]
    for label in ("healthy", "degraded", "critical", "unknown"):
        in_chat = set(groups.get(label, []))
        in_view = {n.n for n in view.nodes if n.health == label}
        assert in_chat == in_view, (scenario, label, in_chat, in_view)
    assert discord_preview(answer(config, store, fleet, "review"))["embeds"]


def test_every_string_is_redacted_and_bounded(tmp_path):
    from clawops.config import ClawOpsConfig
    config = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    store = StateStore(tmp_path)
    hostile = "dev\x1b[31m 192.168.4.4 aa:bb:cc:dd:ee:ff " + "x" * 400  # privacy-ok
    store.record_snapshot(target_id=hostile, source="generic", status="degraded", summary=hostile,
                          payload={"metrics": {"latency_ms": 12.5, "evil": 5}, "pending_updates": 0})
    view = fleetview.read(config, store)
    node = view.nodes[0]
    for s in (node.id, node.summary, node.source, *node.faults, *node.readings):
        assert "\x1b" not in s and "192.168.4.4" not in s and "aa:bb:cc" not in s  # privacy-ok
    assert len(node.id) <= 80 and len(node.summary) <= 140
    assert node.metrics == {"latency_ms": 12.5}      # only whitelisted numeric readings are exposed


def test_decision_log_is_the_same_data_the_terminal_shows(seeded):
    config, store = seeded("normal")
    store.record_action("operator", "gate", "dangerous", {"stage": "fail_closed", "command": "rm -rf /"})
    log = fleetview.decisions(store, 5)
    assert log and log[0]["action"] == "gate" and "command" not in str(log)
