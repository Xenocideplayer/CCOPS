"""Real read-only local Linux workstation health probe (Nobara / Fedora / systemd)."""

from __future__ import annotations

import json
import math
import shutil
import subprocess
import sys
from typing import Any

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.config import WorkstationTargetConfig
from clawops.safe_which import which as _which_on_path


_SYSTEM_BIN_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


def _run_readonly(cmd: list[str], timeout: float = 4.0) -> tuple[int, str]:
    if not cmd:
        return 127, ""
    if sys.platform == "win32":  # shutil.which would try the current directory first
        resolved = _which_on_path(cmd[0])
    else:
        resolved = shutil.which(cmd[0], path=_SYSTEM_BIN_PATH)
    if not resolved:
        return 127, ""
    try:
        proc = subprocess.run(
            [resolved, *cmd[1:]],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return 127, ""


def _parse_sensors_readings(raw_json: str) -> tuple[float | None, int | None]:
    if not raw_json:
        return None, None
    try:
        data: dict[str, Any] = json.loads(raw_json)
    except ValueError:
        return None, None
    temps: list[float] = []
    fans: list[int] = []
    for chip in data.values():
        if not isinstance(chip, dict):
            continue
        for feat_name, feature in chip.items():
            if not isinstance(feature, dict):
                continue
            # AMD GPU junction/hotspot sensors are rated up to 110C under normal GPU inference, so they are judged
            # against their own limit (_parse_hotspot) and not against the generic workstation thresholds.
            is_hotspot = _is_hotspot(feat_name)
            for key, value in feature.items():
                if not isinstance(value, (int, float)):
                    continue
                if key.endswith("_input") and "temp" in key and float(value) > -50.0 and not is_hotspot:
                    temps.append(float(value))
                elif key.endswith("_input") and "fan" in key and float(value) > 0:
                    fans.append(int(round(float(value))))
    return (round(max(temps), 1) if temps else None), (max(fans) if fans else None)


HOTSPOT_CRIT_C = 110.0        # used when the chip gives no believable limit of its own


def _is_hotspot(feature_name: object) -> bool:
    return any(tok in str(feature_name).lower() for tok in ("junction", "hotspot"))


def _parse_hotspot(raw_json: str) -> tuple[float, float] | None:
    """(reading, limit) of the junction/hotspot sensor closest to, or furthest over, its own critical limit."""
    try:
        data = json.loads(raw_json) if raw_json else {}
    except ValueError:
        return None
    found: list[tuple[float, float]] = []
    for chip in data.values() if isinstance(data, dict) else ():
        for name, feature in chip.items() if isinstance(chip, dict) else ():
            if not isinstance(feature, dict) or not _is_hotspot(name):
                continue
            for key, value in feature.items():
                if not (key.startswith("temp") and key.endswith("_input")) or type(value) not in (int, float):
                    continue
                if not math.isfinite(value) or value <= -50.0:
                    continue
                crit = feature.get(key.removesuffix("_input") + "_crit")
                believable = type(crit) in (int, float) and 50.0 <= crit <= 150.0
                found.append((round(float(value), 1), float(crit) if believable else HOTSPOT_CRIT_C))
    return max(found, key=lambda f: f[0] - f[1]) if found else None


def _parse_sensors_max_temp(raw_json: str) -> float | None:
    return _parse_sensors_readings(raw_json)[0]


def _parse_failed_units(output: str) -> list[str]:
    units: list[str] = []
    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) >= 4 and parts[3] == "failed":
            units.append(parts[0])
    return units


class WorkstationAdapter:
    """Collects real read-only metrics from the local Linux workstation."""

    def __init__(self, target: WorkstationTargetConfig) -> None:
        self.target = target

    def poll(self) -> TargetHealth:
        if not self.target.enabled:
            return TargetHealth(
                target_id=self.target.name,
                source="workstation",
                status=HealthStatus.HEALTHY,
                summary="workstation probe disabled",
            )

        usage = shutil.disk_usage("/")
        disk_pct = round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0

        rc_sensors, sensors_out = _run_readonly(["sensors", "-j"])
        max_temp, max_fan_rpm = _parse_sensors_readings(sensors_out) if rc_sensors == 0 else (None, None)
        hotspot = _parse_hotspot(sensors_out) if rc_sensors == 0 else None

        rc_sys, sys_failed_out = _run_readonly(
            ["systemctl", "--failed", "--plain", "--no-legend"]
        )
        rc_usr, usr_failed_out = _run_readonly(
            ["systemctl", "--user", "--failed", "--plain", "--no-legend"]
        )
        failed_units = (
            (_parse_failed_units(sys_failed_out) if rc_sys == 0 else [])
            + ([f"user:{u}" for u in _parse_failed_units(usr_failed_out)] if rc_usr == 0 else [])
        )

        rc_journal, journal_out = _run_readonly(
            [
                "journalctl",
                "--since",
                f"-{self.target.journal_window_minutes}m",
                "-p",
                "err..emerg",
                "--no-pager",
                "-n",
                "20",
                "-o",
                "short-iso",
            ]
        )
        logs = (
            [
                line
                for line in journal_out.splitlines()
                if line.strip() and not line.startswith("-- ")
            ]
            if rc_journal == 0
            else []
        )

        status = HealthStatus.HEALTHY
        reasons: list[str] = []

        # Audit #6 D10: if all host probes failed (non-zero exit), do NOT report HEALTHY
        if rc_sys != 0 and rc_usr != 0 and rc_journal != 0 and rc_sensors != 0:
            status = HealthStatus.UNKNOWN
            reasons.append("workstation probes unavailable (systemctl/journalctl/sensors failed)")

        if disk_pct >= self.target.disk_crit_pct:
            status = HealthStatus.CRITICAL
            reasons.append(f"root disk {disk_pct}% >= {self.target.disk_crit_pct}%")
        elif disk_pct >= self.target.disk_warn_pct and status == HealthStatus.HEALTHY:
            status = HealthStatus.DEGRADED
            reasons.append(f"root disk {disk_pct}% >= {self.target.disk_warn_pct}%")

        if max_temp is not None:
            if max_temp >= self.target.temp_crit_c:
                status = HealthStatus.CRITICAL
                reasons.append(f"temp {max_temp}C >= {self.target.temp_crit_c}C")
            elif max_temp >= self.target.temp_warn_c and status == HealthStatus.HEALTHY:
                status = HealthStatus.DEGRADED
                reasons.append(f"temp {max_temp}C >= {self.target.temp_warn_c}C")

        if hotspot is not None and hotspot[0] >= hotspot[1]:
            status = HealthStatus.CRITICAL
            reasons.append(f"hotspot {hotspot[0]}C >= {hotspot[1]}C")

        if failed_units:
            if status == HealthStatus.HEALTHY:
                status = HealthStatus.DEGRADED
            reasons.append(f"failed units: {', '.join(failed_units[:5])}")

        metrics: dict[str, float | int | str | bool] = {
            "disk_root_pct": disk_pct,
            "failed_unit_count": len(failed_units),
            "journal_err_count": len(logs),
        }
        if max_temp is not None:
            metrics["max_temp_c"] = max_temp
        if hotspot is not None:
            metrics["hotspot_c"], metrics["hotspot_crit_c"] = hotspot
        if max_fan_rpm is not None:
            metrics["max_fan_rpm"] = max_fan_rpm

        temp_str = f" max_temp={max_temp}C" if max_temp is not None else ""
        if hotspot is not None:
            temp_str += f" hotspot={hotspot[0]}C"
        summary = (
            "; ".join(reasons)
            if reasons
            else f"disk={disk_pct}%{temp_str} failed_units={len(failed_units)}"
        )

        return TargetHealth(
            target_id=self.target.name,
            source="workstation",
            status=status,
            summary=summary,
            metrics=metrics,
            logs=logs,
            details={"failed_units": failed_units},
        )
