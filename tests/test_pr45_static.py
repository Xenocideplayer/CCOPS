"""PR 45 review fixes in the page itself. The pure functions are cut out of app.js and run in node."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "clawops" / "gui" / "static" / "app.js").read_text(encoding="utf-8")
CSS = (ROOT / "clawops" / "gui" / "static" / "app.css").read_text(encoding="utf-8")
GUI_MD = (ROOT / "docs" / "GUI.md").read_text(encoding="utf-8")
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _run(names: list[str], script: str):
    parts = [re.search(r"^const RANK = .*$", JS, re.M).group(0), re.search(r"^const _HOST_SUFFIX_RE = .*$", JS, re.M).group(0)]
    for name in names:
        found = re.search(rf"^function {name}\(.*?^}}$", JS, re.M | re.S)
        assert found, f"app.js has no function {name}"
        parts.append(found.group(0))
    run = subprocess.run(["node", "-"], input="\n".join([*parts, script]), capture_output=True, text=True, timeout=30, encoding="utf-8")
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


# --- finding 8

NODES = [
    {"n": 1, "id": "web", "source": "proxmox", "health": "healthy", "summary": "CPU 3%", "faults": [], "readings": ["CPU 3%"], "age_s": 4,
     "facts": [{"key": "os", "label": "OS", "kind": "text", "value": "A"}]},
    {"n": 2, "id": "web-edge", "source": "storage", "health": "critical", "summary": "Failed disks 2", "faults": ["Failed disks 2"],
     "readings": [], "age_s": 9000, "facts": [{"key": "os", "label": "OS", "kind": "text", "value": "B"}]},
    {"n": 3, "id": "nas", "source": "storage", "health": "healthy", "summary": "ok", "faults": [], "readings": [], "age_s": 7, "facts": []},
]


@needs_node
def test_grouped_card_shows_the_worst_member_and_the_oldest_age() -> None:
    cards = _run(["hostGroupKey", "groupNodes"], f"console.log(JSON.stringify(groupNodes({json.dumps(NODES)})))")
    assert len(cards) == 2
    card = cards[0]
    assert card["primary"]["id"] == "web-edge" and card["health"] == "critical"
    assert card["summary"] == "Failed disks 2" and card["faults"] == ["Failed disks 2"] and card["age_s"] == 9000
    assert sorted(m["id"] for m in card["members"]) == ["web", "web-edge"]
    assert cards[1]["primary"]["id"] == "nas" and cards[1]["age_s"] == 7


@needs_node
def test_drawer_facts_name_their_source_and_none_is_dropped() -> None:
    script = f"const N = {json.dumps(NODES)};" + "console.log(JSON.stringify([factRows(N[1], [N[0], N[1]]), factRows(N[2], [N[2]]), factRows(N[0], [N[0]])]))"
    grouped, empty, alone = _run(["factRows"], script)
    assert [(f["label"], f["value"]) for f in grouped] == [("OS · web-edge (storage)", "B"), ("OS · web (proxmox)", "A")]
    assert empty == [] and alone[0]["label"] == "OS"


def test_card_opens_the_worst_member_and_lists_its_faults() -> None:
    card = JS[JS.index("grid.replaceChildren(...list.map((c) => {"):JS.index("/* Activity */")]
    assert "const n = c.primary;" in card and "openNode(n.id)" in card and "c.faults" in card


# --- finding 9

@needs_node
def test_uplink_tile_claims_only_what_was_measured() -> None:
    cases = [
        {"wan": "unknown", "unifi_configured": False, "dual_wan": False},
        {"wan": "stale", "unifi_configured": False, "dual_wan": True},
        {"wan": "unknown", "unifi_configured": True, "dual_wan": False},
        {"wan": "WAN1", "unifi_configured": True, "dual_wan": False},
        {"wan": "WAN1", "unifi_configured": True, "dual_wan": True},
        {"wan": "WAN2", "unifi_configured": False, "dual_wan": True},      # the demo feeds a gateway reading without a config
    ]
    out = _run(["uplinkTile"], f"console.log(JSON.stringify({json.dumps(cases)}.map(uplinkTile)))")
    assert [t["value"] for t in out] == ["Not monitored", "Not monitored", "unknown", "Single ISP", "WAN1", "WAN2"]
    assert [t["tone"] for t in out] == ["", "", "", "ok", "ok", "warn"]


# --- finding 6 and the stale UPS power note, as shown

@needs_node
def test_ups_text_labels_estimates_and_volt_amps() -> None:
    cases = [
        {"battery": "", "ups_power_watts": 600, "ups_power_estimated": True, "ups_load_pct": 60},
        {"battery": "", "ups_power_watts": 238, "ups_power_estimated": False, "ups_load_pct": None},
        {"battery": "", "ups_power_watts": None, "ups_power_va": 900, "ups_load_pct": 60},
        {"battery": "", "ups_power_watts": None, "ups_power_va": None, "ups_load_pct": None},
    ]
    out = _run(["upsText"], f"console.log(JSON.stringify({json.dumps(cases)}.map(upsText)))")
    assert out == ["about 600 W (estimate) · 60% load", "238 W", "900 VA · 60% load", ""]


# --- findings 1, 4, 7 and 10: what the page draws and sends

def test_approvals_page_draws_the_whole_plan_as_stored() -> None:
    assert "raw: a.detail" in JS
    assert re.search(r"\.row-item \.code\.plan\s*\{[^}]*max-height:\s*none", CSS)        # nothing below a fold


def test_gate_page_has_a_required_target_picker_and_sends_it() -> None:
    gate = JS[JS.index("MOUNT.gate = "):JS.index("MOUNT.console = ")]
    assert "id: 'g-target'" in gate and "d.approval_targets" in gate
    assert "if (requestApproval && !f.target.value)" in gate and "target: f.target.value" in gate


def test_console_model_switch_is_off_without_the_llm_option() -> None:
    console = JS[JS.index("MOUNT.console = "):JS.index("/* ---------- node drawer")]
    assert "cLlm.disabled = !allowed" in console and "--llm" in console


@needs_node
def test_hotspot_dial_uses_the_sensors_own_limit() -> None:
    cases = [{"hotspot_c": 96, "hotspot_crit_c": 95}, {"hotspot_c": 110, "hotspot_crit_c": 120},
             {"hotspot_c": 140, "hotspot_crit_c": 150}, {"hotspot_c": 112}]
    out = _run(["gaugeLimits"], f"console.log(JSON.stringify({json.dumps(cases)}.map((m) => gaugeLimits('hotspot_c', m))))")
    assert [x.get("crit") for x in out] == [95, 120, 150, None]                 # no limit known: no colour bands
    assert out[2]["max"] > 150 and all(x["warn"] < x["crit"] for x in out[:3])
    from clawops.fleetview import CHART_METRICS
    assert CHART_METRICS["hotspot_crit_c"] == 250 and "gaugeLimits(key, node.metrics)" in JS


def test_plan_presets_use_a_target_a_plan_may_name() -> None:
    assert "S.data.plan_targets" in JS and "S.data.approval_targets) || [])[0]" not in JS


def test_plan_page_shows_the_recommendations() -> None:
    assert "recommendations" in JS[JS.index("async function runPlan("):JS.index("async function runCleanupDry(")]


def test_hotspot_has_a_dial_and_a_history_chart() -> None:
    from clawops.fleetview import CHART_METRICS
    assert "hotspot_c" in CHART_METRICS and JS.count("hotspot_c") >= 2


def test_gui_docs_describe_model_mode_and_queuing() -> None:
    row = next(x for x in GUI_MD.splitlines() if x.startswith("| `--llm`"))
    assert "Console" in row
    console = next(x for x in GUI_MD.splitlines() if x.startswith("| Console"))
    assert "--llm" in console and "Console model mode" in console
    section = next(x for x in GUI_MD.splitlines() if x.startswith("**Console model mode.**"))
    assert "ollama.url" in section and "summaries" in section and "facts" in section
    gate = next(x for x in GUI_MD.splitlines() if x.startswith("| Gatekeeper"))
    assert "target" in gate and "queue" in gate.lower()
    assert "The gate tester classifies only." not in GUI_MD
