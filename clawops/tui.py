"""Rich dashboard and local, preview-only operator requests for ClawCenterOPS."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from clawops.collector import CollectorEngine
from clawops.config import ClawOpsConfig
from clawops.scrubber import redact_text
from clawops.store import StateStore


# Only fixed labels and counts may cross the local terminal / preview boundary.
OUTCOMES = {
    "gate": {"safe", "dangerous", "out_of_scope"},
    "canary_update": {"committed", "deferred", "refused"},
    "canary_rollback": {"restored", "rollback_degraded"},
    "self_update": {"deferred", "skipped_blacklisted"},
    "self_update_rollback": {"restored"},
    "approval": {"requested", "approved", "denied", "expired", "used", "dry_run_checked"},
}
STAGES = {"deterministic_prefilter", "cpu_llm_judge", "fail_closed"}
HELP = "Try status, check node 2, update nodes 1-8, history, review, help or quit."
REVIEW_SOURCES = {"proxmox", "workstation", "node_agent", "remote_node"}


def _style(value: str) -> str:
    if value in {"critical", "high", "dangerous", "refused", "failed", "rollback_degraded", "security alert", "offline"}:
        return "bold red"
    if value in {"healthy", "safe", "committed", "restored"}:
        return "bold green"
    return "yellow"


def _literal(config: ClawOpsConfig, value: object) -> Text:
    # Do not allow log data to inject Rich markup or terminal controls.
    clean, _ = redact_text(str(value), config.redaction)
    return Text("".join(c if c.isprintable() else " " for c in clean)[:180])


def _clock(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S")


class PreviewSource(Protocol):
    """The two read operations required by the operator prompt."""

    def latest_snapshots(self) -> list[dict]: ...
    def recent_actions(self, limit: int = 20) -> list[dict]: ...


def recent_decisions(store: PreviewSource, limit: int = 8) -> list[dict]:
    """Never include raw commands, user scope, model explanations or action details."""
    events = []
    for row in store.recent_actions(limit=50):
        kind, outcome = row["action_type"], row["outcome"]
        if outcome not in OUTCOMES.get(kind, set()):
            continue
        event = {"ts": row["ts"], "action": kind, "outcome": outcome}
        if kind == "gate":
            stage = row["details"].get("stage")
            if stage in STAGES:
                event["stage"] = stage
        if kind == "approval" and row["details"].get("via") in ("gui", "discord", "cli"):
            event["via"] = row["details"]["via"]
        events.append(event)
        if len(events) == limit:
            break
    return events


def _stale(row: dict, now: float, config: ClawOpsConfig) -> bool:
    return not 0 <= now - row["ts"] <= 3 * config.poll_interval_seconds


def _ups_power(row: dict) -> str:
    metrics = _metrics(row)
    # Collector snapshots use ups_status, older parser snapshots use status.
    raw = metrics.get("ups_status", metrics.get("status"))
    tokens = set(raw.split()) if isinstance(raw, str) else set()
    if "LB" in tokens or metrics.get("low_battery") is True:
        return "low battery"
    if "OB" in tokens or metrics.get("on_battery") is True:
        return "battery"
    if (row["status"] == "healthy" and "OL" in tokens and tokens <= {"OL", "CHRG"}
            and metrics.get("status", raw) == raw
            and metrics.get("on_battery", False) is False
            and metrics.get("low_battery", False) is False):
        return "mains"
    return "unknown"


@dataclass
class Fleet:
    rows: list[dict]
    wan: str
    power: str
    now: float
    battery: str = ""

    @classmethod
    def read(cls, config: ClawOpsConfig, store: PreviewSource) -> Fleet:
        rows = store.latest_snapshots()
        now = time.time()
        nodes = [r for r in rows if r["source"] not in ("unifi", "ups")]

        def site_reading(source: str) -> str:
            readings = [r for r in rows if r["source"] == source]
            if len(readings) != 1:
                return "unknown"
            row = readings[0]
            if _stale(row, now, config):
                return "stale"
            if row["payload"].get("injection_detected"):
                return "unknown"
            if source == "ups":
                return _ups_power(row)
            metrics = _metrics(row)
            primary = config.unifi.wan1_name if config.unifi else "WAN1"
            backup = config.unifi.wan2_name if config.unifi else "WAN2"
            active = metrics.get("active_wan")
            state = metrics.get("wan_state")
            if active == backup or state == "backup_failover":
                return "WAN2"
            if (state == "primary_healthy" and active == primary
                    and metrics.get("wan1_up") is True and row["status"] == "healthy"):
                return "WAN1"
            return "degraded" if state == "degraded" else "unknown"

        wan = site_reading("unifi")
        power = site_reading("ups")
        battery = []
        if power in ("mains", "battery", "low battery"):
            ups = _metrics(next(r for r in rows if r["source"] == "ups"))
            if _number(ups.get("battery_charge_pct"), 100):
                battery.append(f"{ups['battery_charge_pct']:g}% charged")
            if power in ("battery", "low battery") and _number(ups.get("battery_runtime_s")):
                battery.append(f"{int(ups['battery_runtime_s'] // 60)} min estimated")
        return cls(nodes, wan, power, now, " · ".join(battery))

    def holds(self) -> list[str]:
        reasons = []
        if self.wan != "WAN1":
            reasons.append("WAN2" if self.wan == "WAN2" else f"uplink {self.wan}")
        if self.power != "mains":
            reasons.append(f"power {self.power}")
        return reasons


def _targets(scope: str, size: int) -> list[int]:
    if scope == "all":
        return list(range(1, size + 1))
    selected = set()
    for token in scope.split(","):
        match = re.fullmatch(r"\s*([0-9]{1,5})(?:\s*(?:-|to|through)\s*([0-9]{1,5}))?\s*", token)
        if not match:
            raise ValueError("Use a node number, a range or a comma-separated list.")
        start = int(match[1])
        end = int(match[2] or start)
        if not 1 <= start <= end <= size:
            raise ValueError(f"Use ascending node numbers from 1 to {size}.")
        selected.update(range(start, end + 1))
    return sorted(selected)


def _number(value: object, maximum: int = 10**9) -> bool:
    return type(value) in (int, float) and 0 <= value <= maximum


def _count(value: object) -> int | None:
    return value if type(value) is int and _number(value) else None


def _metrics(row: dict) -> dict:
    values = row["payload"].get("metrics")
    return values if isinstance(values, dict) else {}


def _offline_peers(metrics: dict) -> int | None:
    count = _count(metrics.get("offline_count"))
    online = _count(metrics.get("online_nodes"))
    total = _count(metrics.get("total_nodes"))
    if online is not None and total is not None:
        if online > total or count not in (None, total - online):
            return None
        return total - online
    return count


# Each fact is derived from an explicitly recognized field. Never interpolate
# names, logs, raw sensor strings, disk IDs or operator input into replies.
def _faults(row: dict) -> list[str]:
    m = _metrics(row)
    issues = []
    if row["source"] == "headscale":
        if expired := _count(m.get("expired_key_count")):
            issues.append(f"{expired} expired " + ("key" if expired == 1 else "keys"))
        if offline := _offline_peers(m):
            issues.append(f"{offline} offline " + ("peer" if offline == 1 else "peers"))
    if row["source"] == "storage":
        if count := _count(m.get("issue_count")):
            issues.append(f"Storage issues {count}")
        if count := _count(m.get("error_count")):
            issues.append(f"Probe errors {count}")
    if m.get("canary_ok") is False:
        issues.append("Canary check failed")
    if _number(m.get("percentage_used"), 255) and m["percentage_used"] >= 100:
        issues.append("SSD rated endurance reached")
    if m.get("passed") is False:
        issues.append("SMART check failed")
    if _number(m.get("hotspot_c"), 250) and _number(m.get("hotspot_crit_c"), 250) and m["hotspot_c"] >= m["hotspot_crit_c"]:
        issues.append("Hotspot sensor at its limit")
    for key, label in (
        ("zfs_degraded_count", "Degraded ZFS pools"), ("degraded_vds", "Degraded RAID volumes"),
        ("failed_pds", "Failed disks"), ("bbu_issues", "Controller battery alerts"),
        ("media_errors", "Media errors"), ("reallocated_sectors", "Reallocated or pending sectors"),
        ("psu_fault_count", "Power supply faults"), ("fault_sensor_count", "Sensor faults"),
        ("failed_unit_count", "Failed services"),
    ):
        value = m.get(key)
        # Raw parser output uses arrays. TargetHealth can carry scalar counts.
        if key in ("degraded_vds", "failed_pds", "bbu_issues") and isinstance(value, list):
            value = len(value)
        if count := _count(value):
            issues.append(f"{label} {count}")
    if m.get("healthy") is False and not issues:
        issues.append("Health check failed")
    return issues


def _missing_evidence(row: dict) -> str:
    """A positive adapter status alone cannot establish these observations."""
    m = _metrics(row)
    if row["source"] == "headscale":
        total = _count(m.get("total_nodes"))
        if not total or _count(m.get("online_nodes")) is None or _offline_peers(m) is None:
            return "Mesh counts missing or inconsistent"
        expired = _count(m.get("expired_key_count"))
        if expired is None or expired > total:
            return "Key counts missing or inconsistent"
    if row["source"] == "storage":
        if not _count(m.get("probes_succeeded")):
            return "No verified storage probes"
        if any(_count(m.get(k)) is None for k in ("issue_count", "error_count")):
            return "Storage counts unavailable"
    if row["source"] in ("idrac", "redfish", "ipmi"):
        if not any(_number(m.get(k)) and m[k] > 0 for k in ("max_temp_c", "power_watts", "max_fan_rpm")):
            return "Controller readings unavailable"
    return ""


def _health(config: ClawOpsConfig, fleet: Fleet, row: dict) -> str:
    if _stale(row, fleet.now, config):
        return "stale"
    if row["payload"].get("injection_detected"):
        return "security alert"
    if row["status"] not in ("healthy", "degraded", "critical", "offline"):
        return "unknown"
    if row["status"] == "healthy":
        if _missing_evidence(row):
            return "unknown"
        if _faults(row):
            return "degraded"
    return row["status"]


def _node_reason(config: ClawOpsConfig, fleet: Fleet, row: dict) -> str:
    health = _health(config, fleet, row)
    if health != "healthy":
        return health
    if row["source"] not in REVIEW_SOURCES:
        return "read-only"
    if not config.is_mutable_allowed(row["target_id"]):
        return "outside allowlist"
    return "site hold" if fleet.holds() else "review only"


STORAGE_KEYS = {"zfs_degraded_count", "degraded_vds", "failed_pds", "bbu_issues",
                "passed", "percentage_used", "media_errors", "reallocated_sectors",
                "disk_root_pct", "temp_c"}


def _readings(row: dict, *, storage_only: bool = False) -> list[str]:
    m = _metrics(row)
    readings = []
    if row["source"] == "storage":
        if (count := _count(m.get("probes_succeeded"))) is not None:
            readings.append(f"Probes completed {count}")
    if row["source"] == "headscale":
        online, total = _count(m.get("online_nodes")), _count(m.get("total_nodes"))
        if online is not None and total is not None and online <= total:
            readings.append(f"{online}/{total} peers online")
    for key, label, unit, maximum in (
        ("cpu_pct", "CPU", "%", 100), ("mem_pct", "RAM", "%", 100),
        ("disk_root_pct", "Root disk", "%", 100), ("max_temp_c", "Peak", "°C", 250),
        ("hotspot_c", "Hotspot", "°C", 250),
        ("power_watts", "Power", " W", 100000), ("max_fan_rpm", "Fan", " rpm", 100000),
        ("temp_c", "Drive", "°C", 250), ("percentage_used", "SSD endurance used", "%", 255),
    ):
        if storage_only and key not in STORAGE_KEYS:
            continue
        if _number(m.get(key), maximum):
            readings.append(f"{label} {m[key]:g}{unit}")
    if not storage_only and row["source"] in REVIEW_SOURCES:
        updates = _count(row["payload"].get("pending_updates"))
        if updates is not None:
            readings.append(f"Pending updates {updates}")
    return readings


def _inspect(config: ClawOpsConfig, fleet: Fleet, n: int) -> dict:
    row = fleet.rows[n - 1]
    health = _health(config, fleet, row)
    lines = [f"Node {n} · {health.upper()}"]
    details = []
    if health in ("stale", "unknown", "security alert", "offline"):
        if health == "unknown" and (why := _missing_evidence(row)):
            lines.append(why)
        lines.append("Fresh trusted readings required. Inspect locally.")
    else:
        issues = _faults(row)
        lines.extend(issues)
        if health != "healthy" and not issues:
            lines.append("No specific cause in stored metrics. Check local incidents.")
        details = _readings(row)
    lines.append("Maintenance · " + _node_reason(config, fleet, row))
    return {"title": "Node inspection", "lines": lines, "details": details, "groups": {health: [n]}}


def _inventory(config: ClawOpsConfig, fleet: Fleet, pending: bool) -> dict:
    groups: dict[str, list[int]] = {}
    lines = []
    total = 0
    for n, row in enumerate(fleet.rows, 1):
        health = _health(config, fleet, row)
        if pending and row["source"] not in REVIEW_SOURCES:
            continue
        if health in ("security alert", "stale", "unknown"):
            groups.setdefault("unverified", []).append(n)
        elif pending:
            count = _count(row["payload"].get("pending_updates"))
            if count is None or health == "offline":
                groups.setdefault("unverified", []).append(n)
            elif count:
                total += count
                groups.setdefault("pending", []).append(n)
                lines.append(f"Node {n} · {count} pending")
        elif health == "offline":
            groups.setdefault("offline", []).append(n)
            lines.append(f"Node {n} · offline")
        elif row["source"] == "headscale":
            peers = _offline_peers(_metrics(row))
            if peers is None:
                groups.setdefault("unverified", []).append(n)
            elif peers:
                groups.setdefault("mesh", []).append(n)
                lines.append(f"Node {n} · Headscale reports {peers} offline " +
                             ("peer" if peers == 1 else "peers"))
    if pending:
        lines.insert(0, f"{total} reported updates across {len(groups.get('pending', []))} nodes")
    elif not lines:
        lines.append("No offline nodes or peers reported.")
    if "unverified" in groups:
        lines.append("Unverified rows · " + ", ".join(map(str, groups["unverified"])))
    return {"title": "Pending updates" if pending else "Offline nodes", "lines": lines, "groups": groups}


def answer(config: ClawOpsConfig, store: PreviewSource, fleet: Fleet, request: str) -> dict:
    """Closed grammar. Returns display data only. No execution or approval route."""
    if len(request) > 160:
        raise ValueError("Request too long.")
    line = " ".join(request.strip().lower().replace("–", "-").replace("—", "-").split())
    if line == "review":
        gate = next((e for e in recent_decisions(store, 50) if e["action"] == "gate"), None)
        if not gate:
            return {"title": "Gate review", "lines": ["No recent gate verdict."]}
        guidance = {
            "safe": "Classification only. No command was run.",
            "dangerous": "Blocked. Human review required locally. No approval through chat.",
            "out_of_scope": "Blocked. Check the scope and site conditions before resubmitting.",
        }
        return {"title": "Gate review · " + gate["outcome"], "verdict": gate["outcome"], "lines": [
            f"{_clock(gate['ts'])} UTC  ·  {gate.get('stage', 'unknown stage')}",
            guidance[gate["outcome"]],
        ]}
    if line == "history":
        events = recent_decisions(store)
        return {"title": "Decision history", "lines": [
            f"{_clock(e['ts'])} UTC  {e['action']}  {e['outcome']}" for e in events
        ] or ["No recorded decisions."]}
    if line == "help":
        return {"title": "Operator help", "lines": [
            HELP, "why are my nodes degraded? · why is node 7 critical? · check pve",
            "show offline nodes · show pending updates · show vms · show storage · show power · update nodes 1,3-5",
        ]}
    if line in ("show power", "power"):
        return {"title": "Site power", "lines": [f"UPS · {fleet.power}"],
                "details": [fleet.battery] if fleet.battery else []}
    if not fleet.rows:
        raise ValueError("No stored node readings. Run the simulator or wait for the collector.")
    if line in ("show vms", "show containers", "show guests", "vms", "guests", "containers"):
        lines, details = [], []
        for n, row in enumerate(fleet.rows, 1):
            facts = row["payload"].get("facts")
            if not isinstance(facts, list):
                continue
            guest_facts = [
                f for f in facts
                if isinstance(f, dict) and f.get("key") in ("vms", "lxcs") and isinstance(f.get("value"), str)
            ]
            if not guest_facts:
                continue
            if row["payload"].get("injection_detected"):      # the guest names may be the flagged text
                lines.append(f"Node {n} · withheld, inspect locally")
                continue
            parts = ["STALE"] if _stale(row, fleet.now, config) else []
            for gf in guest_facts:
                lbl = "VMs" if gf["key"] == "vms" else "LXCs"
                val, _ = redact_text(str(gf["value"])[:100], config.redaction)
                val = "".join(c if c.isprintable() else " " for c in val)
                parts.append(f"{lbl}: {val}")
            lines.append(f"Node {n} · " + " · ".join(parts))
        return {"title": "VMs & LXC containers", "lines": lines or ["No Proxmox VM or LXC inventory recorded yet."], "details": details}
    if re.fullmatch(
        r"(?:why (?:are|is) (?:my |the |all )?(?:nodes?|fleet|servers?|hosts?|anything) "
        r"(?:degraded|critical|offline|stale|unhealthy|down|failing)|"
        r"what(?:'s| is) (?:wrong|degraded|critical|down|unhealthy|failing)|"
        r"what needs attention)[?]?",
        line,
    ):
        lines, details = [], []
        groups: dict[str, list[int]] = {}
        for n, row in enumerate(fleet.rows, 1):
            health = _health(config, fleet, row)
            if health == "healthy":
                continue
            groups.setdefault(health, []).append(n)
            issues = _faults(row)
            if not issues and health == "unknown":
                miss = _missing_evidence(row)
                if miss:
                    issues = [miss]
            cause = " · ".join(issues) if issues else "check local incidents or sub-check permissions"
            lines.append(f"Node {n} · {health.upper()} · {cause}")
            details.append(f"Node {n} · Maintenance: {_node_reason(config, fleet, row)}")
        if not lines:
            return {"title": "Needs attention", "lines": ["All monitored nodes currently report healthy."], "groups": {}}
        return {"title": "Degraded & attention nodes", "lines": lines, "details": details, "groups": groups}
    if line in ("show offline nodes", "offline nodes", "offline"):
        return _inventory(config, fleet, pending=False)
    if line in ("show pending updates", "pending updates", "updates"):
        return _inventory(config, fleet, pending=True)
    if line in ("show storage", "storage"):
        lines, details = [], []
        for n, row in enumerate(fleet.rows, 1):
            if row["source"] != "storage" and not STORAGE_KEYS.intersection(_metrics(row)):
                continue
            health = _health(config, fleet, row)
            if health not in ("healthy", "critical", "degraded"):
                line = f"Node {n} · {health}"
                if row["source"] == "storage" and health == "unknown":
                    line = " · ".join(filter(None, [line, _missing_evidence(row), *_faults(row)]))
                lines.append(line)
                continue
            labels = []
            keys = _metrics(row)
            if {"degraded_vds", "failed_pds", "bbu_issues"}.intersection(keys):
                labels.append("RAID")
            if {"passed", "percentage_used", "media_errors", "reallocated_sectors"}.intersection(keys):
                labels.append("SMART")
            if "zfs_degraded_count" in keys:
                labels.append("ZFS")
            lines.append(" · ".join([f"Node {n}", *labels, health, *_faults(row)]))
            readings = _readings(row, storage_only=True)
            if readings:
                details.append(" · ".join([f"Node {n}", *readings]))
        return {"title": "Storage health", "lines": lines or ["No storage readings available."],
                "details": details}

    def _resolve_node_name(raw_name: str) -> int | None:
        want = raw_name.strip().lower()
        for idx, row in enumerate(fleet.rows, 1):
            if str(row.get("target_id", "")).strip().lower() == want:
                return idx
        return None

    why = re.fullmatch(r"why (?:is )?(?:node )?([a-z0-9._-]{1,64})(?: (?:critical|degraded|offline|stale|unhealthy))?[?]?", line)
    if why:
        token = why[1]
        if token.isdigit():
            return _inspect(config, fleet, _targets(token, len(fleet.rows))[0])
        named = _resolve_node_name(token)
        if named is not None:
            return _inspect(config, fleet, named)
        raise ValueError("Use a node number (e.g. node 1) or an exact monitored target name.")
    match = re.fullmatch(r"(status|check|health|update)(?: (?:nodes? )?(.+))?", line)
    if not match or (match[1] == "update" and not match[2]):
        raise ValueError(HELP)
    scope_arg = (match[2] or "all").strip()
    named_idx = _resolve_node_name(scope_arg) if scope_arg != "all" else None
    indexes = [named_idx] if named_idx is not None else _targets(scope_arg, len(fleet.rows))
    if match[1] == "check" and len(indexes) == 1:
        return _inspect(config, fleet, indexes[0])
    groups: dict[str, list[int]] = {}
    classify = _node_reason if match[1] == "update" else _health
    for n in indexes:
        label = classify(config, fleet, fleet.rows[n - 1])
        groups.setdefault(label, []).append(n)
    preview = match[1] == "update"
    lines = [f"Uplink {fleet.wan}  /  Power {fleet.power}"]
    if preview and fleet.holds():
        lines.append("Site hold — " + ", ".join(fleet.holds()))
    for label, numbers in groups.items():
        lines.append(f"{label.capitalize()}  ·  " + ", ".join(map(str, numbers)))
    if preview:
        lines.append("No updates queued or executed. Recheck conditions before any maintenance.")
    return {"title": "Update preview" if preview else "Node health", "lines": lines, "groups": groups}


def discord_preview(result: dict) -> dict:
    """Local, non-mentioning Discord payload. Never attach telemetry or controls."""
    description = "\n".join(result["lines"])
    color = {"dangerous": 0xDF4949, "out_of_scope": 0xEDAD33, "safe": 0x27AE82}.get(
        result.get("verdict"), 0x438BCC
    )
    if len(description) > 3900:
        raise ValueError("Too many nodes for a Discord card. Choose a smaller range.")
    return {
        "allowed_mentions": {"parse": []},
        "embeds": [{"color": color, "title": "ClawCenterOPS · " + result["title"], "description": description,
                    "footer": {"text": "Unsent preview · no actions executed"}}],
    }


def _table(title: str, columns: list[str]) -> Table:
    table = Table(title=title, title_justify="left", title_style="bold cyan",
                  expand=True, box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
    for name in columns:
        table.add_column(name)
    return table


def render_dashboard(config: ClawOpsConfig, store: StateStore, total_llm_calls: int = 0,
                     *, fleet: Fleet | None = None, demo: bool = False) -> Group:
    fleet = fleet or Fleet.read(config, store)
    mode = "OFFLINE DEMO" if demo else config.mode
    header = Text.assemble(
        ("ClawCenterOPS", "bold cyan"), f"  {mode}  ",
        (f"{fleet.wan}  /  Power {fleet.power}", "yellow" if fleet.holds() else "green"),
        (f"  LLM {total_llm_calls}  {_clock(fleet.now)} UTC", "dim"),
    )
    unknown = [str(i) for i, r in enumerate(fleet.rows, 1)
               if _health(config, fleet, r) in ("unknown", "stale", "security alert")]
    if unknown:
        header.append("\nUnverified rows · " + ", ".join(unknown), style="yellow")
    if fleet.battery:
        header.append("\nUPS · " + fleet.battery, style="dim")
    if fleet.holds():
        header.append("\nPreview hold · " + ", ".join(fleet.holds()), style="yellow")
    table = _table("Fleet health", ["#", "Target", "Source", "Health", "Age", "Summary", "Updates"])
    if not fleet.rows:
        table.add_row("—", "Waiting for snapshots", "", "", "", "", "")
    for index, row in enumerate(fleet.rows, 1):
        payload = row["payload"]
        status = _health(config, fleet, row)
        summary = row["summary"]
        source = row["source"]
        metrics = _metrics(row)
        if status == "stale":
            summary = "Refresh readings"
        elif payload.get("injection_detected"):
            summary = "Security alert · inspect locally"
        elif status == "unknown":
            summary = _missing_evidence(row) or "No verified reading"
        elif source != "headscale" and (faults := _faults(row)):
            summary = " · ".join(faults)
        elif source == "storage":
            summary = " · ".join(_readings(row)) or "Check local storage"
        elif source == "proxmox" and status == "healthy" and "cpu_pct" in metrics:
            summary = " · ".join(_readings(row)[:2])
        elif source == "headscale" and "online_nodes" in metrics:
            summary = (f"{metrics.get('online_nodes')}/{metrics.get('total_nodes', '?')} online · "
                       f"{metrics.get('expired_key_count', '?')} expired")
        elif source == "idrac" and metrics.get("transport") in ("redfish", "ipmi"):
            source = metrics["transport"]
            if status == "healthy":
                summary = (f"{metrics.get('max_temp_c', '?')}°C · "
                           f"{metrics.get('power_watts', '?')}W · {metrics.get('max_fan_rpm', '?')}rpm")
        elif "percentage_used" in metrics and _number(metrics["percentage_used"], 255):
            summary = f"SSD wear {metrics['percentage_used']:g}%"
        age = int(fleet.now - row["ts"])
        updates = _count(payload.get("pending_updates"))
        if row["source"] not in REVIEW_SOURCES or status not in ("healthy", "degraded", "critical"):
            updates = None
        table.add_row(str(index), _literal(config, row["target_id"]), _literal(config, source),
                      Text(status.upper(), style=_style(status)), f"{age}s" if age >= 0 else "?",
                      _literal(config, summary), str(updates) if updates is not None else "—")

    alerts = _table("Recent incidents", ["UTC", "Target", "Severity", "Category", "Brief"])
    for inc in store.recent_incidents(limit=4):
        brief = (inc.get("triage") or {}).get("root_cause_hypothesis") or inc["summary"]
        if inc["injection_detected"]:
            brief = "Injection flagged · content withheld"
        alerts.add_row(_clock(inc["ts"]), _literal(config, inc["target_id"]),
                       Text(inc["severity"].upper(), style=_style(inc["severity"])),
                       _literal(config, inc["category"]), _literal(config, brief))

    actions = _table("Gatekeeper and maintenance", ["UTC", "Action", "Outcome", "Stage"])
    for e in recent_decisions(store, limit=5):
        actions.add_row(_clock(e["ts"]), e["action"], Text(e["outcome"], style=_style(e["outcome"])),
                        e.get("stage", "—"))
    deployments = _table("Deployments and rollbacks", ["UTC", "Target", "Attempt", "State", "Reason"])
    for dep in store.recent_deployments(limit=4):
        deployments.add_row(_clock(dep["ts"]), _literal(config, dep["target_id"]),
                            _literal(config, f"{dep['from_version']} → {dep['to_version']}"),
                            Text(dep["state"], style=_style(dep["state"])), _literal(config, dep["reason"]))
    sections = [Panel(header, border_style="cyan"), table]
    for panel in (alerts, actions, deployments):
        if panel.row_count:
            sections.append(panel)
    return Group(*sections)


def run_tui(config: ClawOpsConfig, store: StateStore, once: bool = False,
            refresh_seconds: float = 5.0, enable_llm_triage: bool = True) -> None:
    console = Console()
    engine = CollectorEngine(config, store)
    calls = 0

    def refresh() -> Group:
        nonlocal calls
        calls += engine.poll_once(enable_llm_triage=enable_llm_triage).llm_calls_made
        return render_dashboard(config, store, total_llm_calls=calls)

    if once:
        console.print(refresh())
        return
    try:
        with Live(refresh(), console=console, auto_refresh=False) as live:
            while True:
                time.sleep(max(1.0, refresh_seconds))
                live.update(refresh(), refresh=True)
    except KeyboardInterrupt:
        pass
