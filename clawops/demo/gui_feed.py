"""Offline synthetic fleet for the GUI demo mode.

Everything here is invented. It never reads a host config, never opens a
network socket and never touches real credentials. Readings drift smoothly so
dials and graphs have something to show, and six scenarios reproduce the same
faults as the terminal demo.
"""

from __future__ import annotations

import json
import math
import random
import tempfile
import time
from pathlib import Path

from clawops.config import ClawOpsConfig
from clawops.store import StateStore

SCENARIOS = ("normal", "battery", "wan2", "disk", "missing", "outage")
SCENARIO_LABELS = {
    "normal": "All clear",
    "battery": "UPS on battery",
    "wan2": "WAN2 failover",
    "disk": "Disk fault",
    "missing": "Missing readings",
    "outage": "Power and WAN outage",
}
TICK_SECONDS = 5.0
BACKFILL_POINTS = 120
BACKFILL_STEP = 20.0


def _generic_id(target_id: str) -> str:
    """Strip hardware model suffixes used by the terminal demo."""
    return target_id.split("-R7")[0]


class DemoFeed:
    """Writes drifting synthetic snapshots into a throwaway store."""

    tick_seconds = TICK_SECONDS

    @staticmethod
    def scenario_options() -> list[dict[str, str]]:
        return [{"id": s, "label": SCENARIO_LABELS[s]} for s in SCENARIOS]

    def __init__(self, store: StateStore, seed: int = 7) -> None:
        self.store = store
        self.rng = random.Random(seed)
        self.scenario = "normal"
        self.battery_pct = 100.0
        self.ticks = 0
        self._active: set[tuple[str, str]] = set()

    # -- construction ------------------------------------------------------
    @classmethod
    def create(cls, seed: int = 7) -> tuple[ClawOpsConfig, StateStore, DemoFeed, Path]:
        directory = Path(tempfile.mkdtemp(prefix="clawops-gui-demo-"))
        ids = [f"node-{n:02}" for n in range(1, 9)]
        config = ClawOpsConfig(
            workstation={"enabled": False},
            storage={"data_dir": directory},
            gating={"allowlisted_mutable_targets": [i for i in ids if i not in ("node-04", "node-07")]},
        )
        store = StateStore(directory)
        feed = cls(store, seed=seed)
        feed.backfill()
        feed.seed_activity()
        return config, store, feed, directory

    # -- sample generation -------------------------------------------------
    def _rows(self, scenario: str, t: float) -> list[dict]:
        from clawops.demo.data import sample_rows as _sample_rows

        rows = _sample_rows(
            scenario in ("wan2", "outage"),
            scenario in ("battery", "outage"),
            scenario == "disk",
            scenario == "missing",
        )
        out = []
        for row in rows:
            row = dict(row, payload=json.loads(json.dumps(row["payload"])))
            row["target_id"] = _generic_id(row["target_id"])
            metrics = row["payload"]["metrics"]
            phase = (sum(map(ord, row["target_id"])) % 11) * 0.7
            wave = math.sin(t / 95.0 + phase)
            slow = math.sin(t / 410.0 + phase * 1.3)
            noise = self.rng.uniform(-1.0, 1.0)
            if "cpu_pct" in metrics:
                metrics["cpu_pct"] = round(min(97.0, max(3.0, metrics["cpu_pct"] + 11 * wave + 3 * noise)), 1)
            if "mem_pct" in metrics:
                metrics["mem_pct"] = round(min(96.0, max(10.0, metrics["mem_pct"] + 4 * slow + noise)), 1)
            if "max_temp_c" in metrics:
                metrics["max_temp_c"] = round(metrics["max_temp_c"] + 3.5 * wave + 0.6 * noise, 1)
                metrics["power_watts"] = round(metrics["power_watts"] + 14 * wave + 2 * noise)
                metrics["max_fan_rpm"] = round(metrics["max_fan_rpm"] + 240 * wave + 30 * noise)
            if "disk_root_pct" in metrics:
                metrics["disk_root_pct"] = round(metrics["disk_root_pct"] + 0.4 * slow, 1)
                metrics["temp_c"] = round(metrics["temp_c"] + 2.5 * wave + 0.4 * noise, 1)
            if row["source"] == "ups":
                metrics["battery_charge_pct"] = round(self.battery_pct, 1)
                metrics["battery_runtime_s"] = int(self.battery_pct * 14)
            out.append(row)
        return out

    def _advance_battery(self, scenario: str) -> None:
        if scenario in ("battery", "outage"):
            self.battery_pct = max(8.0, self.battery_pct - 2.4)
        else:
            self.battery_pct = min(100.0, self.battery_pct + 3.0)

    def tick(self, now: float | None = None) -> int:
        """Write one frame of readings at the current time. Returns row count."""
        now = time.time() if now is None else now
        self._advance_battery(self.scenario)
        rows = self._rows(self.scenario, now)
        for row in rows:
            self.store.record_snapshot(
                row["target_id"], row["source"], row["status"], row["summary"], row["payload"]
            )
        self._announce(rows)
        self.ticks += 1
        return len(rows)

    def set_scenario(self, scenario: str) -> None:
        if scenario not in SCENARIOS:
            raise ValueError("Unknown scenario.")
        self.scenario = scenario
        self.tick()

    # -- history and activity ---------------------------------------------
    def backfill(self, points: int = BACKFILL_POINTS, step: float = BACKFILL_STEP) -> None:
        """Insert past readings directly so graphs are populated on first load."""
        end = time.time()
        with self.store._connect() as conn:
            for i in range(points, 0, -1):
                t = end - i * step
                age = i
                scenario = "disk" if 14 <= age < 26 else "wan2" if 34 <= age < 40 else "normal"
                for row in self._rows(scenario, t):
                    conn.execute(
                        "INSERT INTO snapshots (ts, target_id, source, status, summary, payload_json) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (t, row["target_id"], row["source"], row["status"], row["summary"],
                         json.dumps(row["payload"], sort_keys=True)),
                    )

    def seed_activity(self) -> None:
        s = self.store
        s.record_action("operator", "gate", "dangerous", {"stage": "fail_closed"})
        s.record_action("operator", "gate", "safe", {"stage": "deterministic_prefilter"})
        s.record_action("node-01", "canary_update", "deferred", {})
        s.record_action("node-01", "canary_rollback", "restored", {})
        s.record_deployment("node-01", "v1", "v2", "rolled_back", "Check failed, v1 restored")
        s.record_deployment("node-02", "v3", "v4", "committed", "Verified healthy on v4")
        self.tick()

    def seed_approvals(self, queue) -> None:
        """Two invented blocked commands so the approval screen has something to show."""
        queue.request("systemctl restart nginx", "Restart nginx", "web-01", "out_of_scope", "deterministic_prefilter",
                      "Restart is outside the declared read-only scope", ttl=86400)
        queue.request("rm -rf /var/log/old", "Free disk space", "node-02", "dangerous", "fail_closed",
                      "Recursive delete is never allowed without a human", ttl=86400)

    def _announce(self, rows: list[dict]) -> None:
        """Record one incident per distinct fault, never one per tick."""
        for row in rows:
            key = (row["target_id"], row["status"])
            if row["status"] == "healthy":
                self._active = {k for k in self._active if k[0] != row["target_id"]}
                continue
            if key in self._active:
                continue
            self._active.add(key)
            severity = "high" if row["status"] == "critical" else "medium"
            category = {"idrac": "hardware", "ups": "hardware", "unifi": "network",
                        "headscale": "network", "workstation": "workstation"}.get(row["source"], "service")
            self.store.record_incident(
                row["target_id"], severity, category,
                f"demo-{row['target_id']}-{row['status']}",
                f"{row['source']} reports {row['status']}",
                triage={
                    "severity": severity, "category": category, "used_llm": False,
                    "root_cause_hypothesis": f"Synthetic {row['status']} reading on {row['source']}",
                    "recommended_action": "Inspect locally. No action is taken by the dashboard.",
                    "escalate_to_tier2": False, "injection_detected": False,
                    "model": "deterministic-fallback",
                },
            )


def demo_scan(network, *, progress=None, cancel=None, monitored_hosts=None, **_):
    """Pretend network scan for demo mode only: invented devices on documentation addresses, no sockets."""
    from clawops import discovery

    note = progress or (lambda *_: None)
    spec = [
        (10, [22, 80, 443], dict(redfish={"Vendor": "Dell", "Product": "iDRAC"}), "rack-bmc"),
        (11, [22, 80, 443, 8006], dict(http={8006: {"title": "Proxmox Virtual Environment", "server": "pve-api-daemon"}}), "hv1"),
        (12, [22, 80, 443], dict(ipmi=True), "old-server"),
        (20, [80, 443, 5000, 5001], dict(http={5000: {"title": "Synology DiskStation", "server": "nginx"}}), "nas"),
        (21, [22], dict(ssh_banner="OpenSSH_9.2p1 Debian-2+deb12u3"), "pi"),
        (22, [8123], dict(http={8123: {"title": "Home Assistant", "server": ""}}), "hass"),
        (23, [3493], {}, "ups"),
        (30, [80, 443, 8443], dict(http={8443: {"title": "UniFi Network", "server": ""}}), "gateway"),
        (40, [631, 9100], {}, "printer"),
        (50, [80], dict(http={80: {"title": "Router login", "server": "lighttpd"}}), ""),
    ]
    for i in range(0, 11):
        if cancel is not None and cancel.is_set():
            break
        note("Checking addresses", i * 25, 254)
        time.sleep(0.12)
    evidence = []
    for octet, ports, extra, host in spec:
        ev = discovery.Evidence(ip=f"192.0.2.{octet}", ports=ports, hostname=host)
        for k, v in extra.items():
            setattr(ev, k, v)
        evidence.append(ev)
    note("Identifying devices", len(evidence), len(evidence))
    devices = discovery.build_devices(evidence, set(monitored_hosts or ()))
    return discovery.ScanResult(network=str(network), hosts_scanned=254, alive=len(evidence), seconds=1.4, devices=devices)
