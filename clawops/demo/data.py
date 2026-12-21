"""The single source of synthetic data for every demo surface.

Used only by the explicit demo and sandbox entry points (`chat --demo`, `gui --demo`, `sandbox-feed`,
`sandbox-query`). Live code must never import this package; a test enforces that.
"""

from __future__ import annotations

from pathlib import Path

from clawops.config import ClawOpsConfig
from clawops.store import StateStore
from clawops.tui import Fleet, answer

SCENARIOS = ("normal", "battery", "wan2", "disk", "missing", "outage")


def scenario_flags(scenario: str) -> tuple[bool, bool, bool, bool]:
    """(backup WAN, on battery, disk fault, missing readings) for a named scenario."""
    return (scenario in ("wan2", "outage"), scenario in ("battery", "outage"), scenario == "disk", scenario == "missing")


def demo_id(n: int) -> str:
    return f"node-{n:02}" + {1: "-R730", 4: "-R710"}.get(n, "")


DEMO_FACTS = [
    {"key": "os", "label": "Operating system", "kind": "text", "value": "Sample Linux 12"},
    {"key": "uptime", "label": "Uptime", "kind": "duration", "value": 93784},
    {"key": "mem_total", "label": "Memory installed", "kind": "bytes", "value": 34359738368},
    {"key": "mem_used", "label": "Memory in use", "kind": "bytes", "value": 12884901888},
    {"key": "mem_pct", "label": "Memory in use", "kind": "percent", "value": 37.5},
    {"key": "disk_total", "label": "Main disk size", "kind": "bytes", "value": 2000398934016},
    {"key": "temp", "label": "Hottest sensor", "kind": "temp", "value": 41},
    {"key": "cpus", "label": "CPU cores", "kind": "count", "value": 12},
    {"key": "reboot", "label": "Restart needed", "kind": "flag", "value": False},
]


def sample_rows(backup: bool, battery: bool, disk: bool, missing: bool) -> list[dict]:
    rows = []

    def add(target_id, source, status, summary, payload):
        rows.append(dict(target_id=target_id, source=source, status=status, summary=summary, payload=payload))

    for n in range(1, 9):
        source = {4: "idrac", 6: "workstation", 7: "headscale"}.get(n, "proxmox")
        metrics = {"cpu_pct": 10 + 8 * n, "mem_pct": 28 + 5 * n}
        if n == 1:
            metrics.update(degraded_vds=int(disk), failed_pds=int(disk), bbu_issues=0)
        elif n == 4:
            metrics = {"transport": "ipmi", "max_temp_c": 42, "power_watts": 127, "max_fan_rpm": 3200}
        elif n == 6:
            metrics = {"disk_root_pct": 63, "percentage_used": 21, "temp_c": 39,
                       "passed": True, "media_errors": 0, "reallocated_sectors": 0}
        elif n == 7:
            metrics = {"online_nodes": 5, "total_nodes": 6, "offline_count": 1, "expired_key_count": 1}
        if missing and n in (4, 7):
            metrics = {}
        status = "critical" if n == 7 and not missing else "degraded" if n == 1 and disk else "healthy"
        payload = {"metrics": metrics, "pending_updates": 0 if n in (4, 7) else n}
        if n == 6:
            payload["facts"] = DEMO_FACTS
        add(demo_id(n), source, status, "Sample workload", payload)
    add("uplink", "unifi", "degraded" if backup else "healthy", "Sample WAN",
        {"metrics": {} if missing else {
            "wan_state": "backup_failover" if backup else "primary_healthy",
            "active_wan": "WAN2" if backup else "WAN1", "wan1_up": not backup,
        }})
    add("power", "ups", "degraded" if battery else "healthy", "Sample UPS",
        {"metrics": {"ups_status": "OB DISCHRG" if battery else "OL CHRG",
                     "on_battery": battery, "low_battery": False,
                     "battery_charge_pct": 72 if battery else 100,
                     "battery_runtime_s": 1080 if battery else 3600}})
    return rows


def demo_readings(store: StateStore, backup: bool, battery: bool, disk: bool, missing: bool = False) -> None:
    for row in sample_rows(backup, battery, disk, missing):
        store.record_snapshot(**row)


def sample_config(directory: Path) -> ClawOpsConfig:
    return ClawOpsConfig(
        workstation={"enabled": False}, storage={"data_dir": directory},
        gating={"allowlisted_mutable_targets": [demo_id(n) for n in range(1, 9) if n not in (4, 7)]},
    )



def simulate_card(config: ClawOpsConfig, store: StateStore, fleet: Fleet, line: str) -> dict:
    """Rehearse a response only against the seeded, temporary demo store."""
    result = answer(config, store, fleet, "review")
    if line == "card approve":
        feedback = "Approval unavailable. The block stands."
    elif line == "card deny":
        feedback = "Denial preview. The block stands."
    else:
        feedback = "Try card deny or card approve. No response will be sent."
    result["lines"].append(feedback)
    return result

