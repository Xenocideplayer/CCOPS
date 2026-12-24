"""The shared, read-only view of the fleet that every front end uses.

The terminal dashboard, the web GUI, the chat console and the Discord cards all describe the same
fleet. They used to each reach into `clawops.tui` internals. This module is the one public contract
between the collector's stored readings and anything that shows them:

* `read()` turns the latest stored readings into `FleetView`, with health, faults and reasons computed
  once by the same rules as the terminal dashboard (it calls those rules, it does not copy them).
* Every string it returns has already been redacted, stripped of control characters and length-bounded,
  so a front end cannot forget to do it.
* `decisions()` is the single decision log (gate verdicts, update decisions and approvals).

Nothing here writes, executes or approves anything.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from clawops.config import ClawOpsConfig
from clawops.scrubber import redact_text
from clawops.store import StateStore
from clawops.tui import (
    Fleet, _count, _faults, _health, _metrics, _missing_evidence, _node_reason, _number, _readings, _stale,
    recent_decisions,
)

HEALTH_ORDER = ("healthy", "degraded", "critical", "unknown")
# Numeric readings a front end may chart, with sane upper bounds. Anything else is not exposed as a number.
CHART_METRICS: dict[str, float] = {
    "cpu_pct": 100, "mem_pct": 100, "disk_root_pct": 100, "max_temp_c": 250, "hotspot_c": 250, "hotspot_crit_c": 250,
    "power_watts": 100000, "max_fan_rpm": 100000, "temp_c": 250, "percentage_used": 255,
    "battery_charge_pct": 100, "battery_runtime_s": 10**7, "online_nodes": 10**6,
    "total_nodes": 10**6, "expired_key_count": 10**6, "latency_ms": 60000,
}
REVIEWABLE_SOURCES = ("proxmox", "workstation", "node_agent", "remote_node")


def safe_text(config: ClawOpsConfig, value: object, limit: int = 160) -> str:
    """Redact, strip terminal controls and bound a string before it leaves the server."""
    text, _ = redact_text(str(value)[: max(limit * 2, 200)], config.redaction)   # bound the work before the regexes run
    return "".join(c if c.isprintable() else " " for c in text)[:limit]


@dataclass(frozen=True)
class NodeView:
    n: int
    id: str
    source: str
    health: str
    maintenance: str
    summary: str
    faults: list[str]
    readings: list[str]
    metrics: dict[str, float]
    age_s: int
    updates: int | None
    injection: bool
    spark: list[float] = field(default_factory=list)
    facts: list[dict] = field(default_factory=list)


@dataclass(frozen=True)
class FleetView:
    now: float
    nodes: list[NodeView]
    counts: dict[str, int]
    wan: str
    power: str
    battery: str
    holds: list[str]
    battery_pct: float | None
    runtime_min: int | None


FACT_KINDS = ("text", "bytes", "duration", "percent", "count", "temp", "flag")


def clean_facts(config: ClawOpsConfig, raw: object) -> list[dict]:
    """Typed facts from an OS plugin, re-checked here because stored data is not trusted: only known kinds,
    finite numbers, cleaned and bounded text, at most 24 entries."""
    out: list[dict] = []
    if not isinstance(raw, list):
        return out
    for f in raw[:24]:
        if not isinstance(f, dict) or f.get("kind") not in FACT_KINDS:
            continue
        kind, value = f["kind"], f.get("value")
        if kind == "text":
            value = safe_text(config, value, 80)
        elif kind == "flag":
            if not isinstance(value, bool):
                continue
        else:
            floor = -100 if kind == "temp" else 0
            if type(value) not in (int, float) or not (floor <= value <= (300 if kind == "temp" else 1e18)):
                continue
        out.append({"key": safe_text(config, f.get("key", ""), 40), "label": safe_text(config, f.get("label", ""), 40),
                    "kind": kind, "value": value})
    return out


def _summary(config: ClawOpsConfig, row: dict, health: str, faults: list[str]) -> str:
    if health == "stale":
        return "Refresh readings"
    if row["payload"].get("injection_detected"):
        return "Security alert · inspect locally"
    if health == "unknown":
        return _missing_evidence(row) or "No verified reading"
    if faults:
        return " · ".join(faults)
    shown = _readings(row)[:2]
    return " · ".join(shown) if shown else safe_text(config, row["summary"], 100)


def current_ups_metrics(config: ClawOpsConfig, rows: list[dict], now: float) -> dict[str, Any]:
    """The UPS's numbers, or nothing when they are old, flagged, or could belong to either of two UPSes."""
    ups = [r for r in rows if r["source"] == "ups"]
    if len(ups) != 1 or _stale(ups[0], now, config) or ups[0]["payload"].get("injection_detected"):
        return {}
    return _metrics(ups[0])


def read(config: ClawOpsConfig, store: StateStore, *, spark_window_s: int = 900) -> FleetView:
    fleet = Fleet.read(config, store)
    rows = store.latest_snapshots()
    sparks: dict[str, list[float]] = {}
    for item in store.snapshot_history(since=fleet.now - spark_window_s, limit=6000):
        m = item["metrics"]
        for key in ("cpu_pct", "max_temp_c", "disk_root_pct", "battery_charge_pct", "latency_ms"):
            if _number(m.get(key), CHART_METRICS[key]):
                sparks.setdefault(item["target_id"], []).append(float(m[key]))
                break
    counts = {k: 0 for k in HEALTH_ORDER}
    counts.update(stale=0, security=0)
    nodes: list[NodeView] = []
    for n, row in enumerate(fleet.rows, 1):
        health = _health(config, fleet, row)
        faults = _faults(row)
        metrics = _metrics(row)
        source = metrics.get("transport") if row["source"] == "idrac" and metrics.get("transport") in (
            "redfish", "ipmi") else row["source"]
        updates = _count(row["payload"].get("pending_updates"))
        key = {"stale": "unknown", "security alert": "critical", "offline": "critical"}.get(health, health)
        counts[key if key in counts else "unknown"] += 1
        if health == "stale":
            counts["stale"] += 1
        if health == "security alert":
            counts["security"] += 1
        nodes.append(NodeView(
            n=n, id=safe_text(config, row["target_id"], 80), source=safe_text(config, source, 24), health=health,
            maintenance=_node_reason(config, fleet, row),
            summary=safe_text(config, _summary(config, row, health, faults), 140),
            faults=[safe_text(config, f, 80) for f in faults],
            readings=[safe_text(config, r, 60) for r in _readings(row)],
            metrics={k: v for k, v in metrics.items() if k in CHART_METRICS and _number(v, CHART_METRICS[k])},
            age_s=max(0, int(fleet.now - row["ts"])),
            updates=updates if row["source"] in REVIEWABLE_SOURCES and health in ("healthy", "degraded", "critical") else None,
            injection=bool(row["payload"].get("injection_detected")),
            spark=sparks.get(row["target_id"], [])[-40:],
            # Facts are free text the device chose, so they are withheld with the rest of a flagged node's text.
            facts=[] if row["payload"].get("injection_detected") else clean_facts(config, row["payload"].get("facts")),
        ))
    um = current_ups_metrics(config, rows, fleet.now)
    return FleetView(
        now=fleet.now, nodes=nodes, counts=counts, wan=fleet.wan, power=fleet.power, battery=fleet.battery,
        holds=fleet.holds(),
        battery_pct=um.get("battery_charge_pct") if _number(um.get("battery_charge_pct"), 100) else None,
        runtime_min=int(um["battery_runtime_s"] // 60) if _number(um.get("battery_runtime_s"), 10**7) else None,
    )


def decisions(store: Any, limit: int = 20) -> list[dict]:
    """The single decision log: one list for gate verdicts, update decisions and (later) approvals."""
    return recent_decisions(store, limit)
