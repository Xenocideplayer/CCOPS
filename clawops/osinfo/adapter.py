"""Collector adapter for the OS plugins. Opt-in: `os_info.enabled: true`."""

from __future__ import annotations

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.config import OsInfoConfig
from clawops.osinfo import Host, Plugin, plain, select


class OsInfoAdapter:
    def __init__(self, cfg: OsInfoConfig, plugin: Plugin | None = None, host: Host | None = None,
                 informational: bool = False) -> None:
        # informational: another adapter (the workstation check) already judges this machine's disk and services.
        # Then this one only supplies facts and never raises a second alarm or a second triage brief.
        self.informational = informational
        self.cfg = cfg
        self.plugin = plugin or select()
        self.host = host or Host()

    def poll(self) -> TargetHealth:
        self.host.reset()
        reading = self.plugin.collect(self.host)
        problems, critical = list(reading.problems), list(reading.critical)
        disk = reading.metrics.get("disk_root_pct")
        if isinstance(disk, (int, float)):
            if disk >= self.cfg.disk_crit_pct:
                critical.append(f"disk {disk:g}% full")
            elif disk >= self.cfg.disk_warn_pct:
                problems.append(f"disk {disk:g}% full")
        mem = reading.metrics.get("mem_pct")
        if isinstance(mem, (int, float)) and mem >= self.cfg.mem_warn_pct:
            problems.append(f"memory {mem:g}% in use")
        if self.informational:
            problems, critical = [], []
        if not reading.facts:
            status, summary = HealthStatus.UNKNOWN, f"{self.plugin.name} plugin returned nothing"
        elif critical:
            status, summary = HealthStatus.CRITICAL, "; ".join(critical + problems)
        elif problems:
            status, summary = HealthStatus.DEGRADED, "; ".join(problems)
        else:
            status = HealthStatus.HEALTHY
            os_name = next((f["value"] for f in reading.facts if f["key"] == "os"), self.plugin.name)
            summary = plain(os_name, 60)
        metrics: dict = dict(reading.metrics)
        metrics["os_plugin"] = self.plugin.name
        return TargetHealth(
            target_id=self.cfg.name, source="os_info", status=status, summary=summary, metrics=metrics,
            details={"facts": reading.facts},
        )
