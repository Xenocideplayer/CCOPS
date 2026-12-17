"""Strictly read-only multi-vendor, multi-generation BMC adapter (DMTF Redfish + IPMI v2.0).

Supports:
  - transport='redfish': Auto-discovers /redfish/v1/Chassis & /Systems across Dell iDRAC 7/8/9,
    HPE iLO 4/5/6, Supermicro X11/X12/X13, Lenovo XCC, ASUS ASMB9+, and OpenBMC.
  - transport='ipmi': Strictly read-only ipmitool (RMCP+) for legacy BMCs without Redfish such as
    Dell PowerEdge R710 (iDRAC 6), HPE iLO 2/3, Supermicro X8/X9/X10, and IBM IMM/IMM2.

By design, this adapter exposes ZERO power, reset, BIOS, raw, or firmware mutation methods.
"""

from __future__ import annotations

import os
import re
import subprocess
from typing import Any, Callable

import httpx

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.config import IdracTargetConfig

# Hardcoded read-only ipmitool subcommands (NEVER chassis power / raw / mc reset / user / lan set)
_READONLY_IPMI_SUBCOMMANDS: dict[str, list[str]] = {
    "sdr_temp": ["sdr", "type", "Temperature"],
    "sdr_fan": ["sdr", "type", "Fan"],
    "sdr_current": ["sdr", "type", "Current"],
    "chassis": ["chassis", "status"],
    "sel": ["sel", "list", "last", "20"],
}

_TEMP_VAL_RE = re.compile(r"(-?\d+(?:\.\d+)?)\s*degrees?\s*C", re.I)
_RPM_VAL_RE = re.compile(r"(\d+(?:\.\d+)?)\s*RPM", re.I)
_WATTS_VAL_RE = re.compile(r"(\d+(?:\.\d+)?)\s*Watts?", re.I)


def parse_ipmitool_sdr(output: str) -> dict[str, Any]:
    """Parse real `ipmitool sdr elist` / `sdr type ...` output (Dell iDRAC 6 R710, HPE, Supermicro)."""
    temps: list[float] = []
    fans_rpm: list[int] = []
    watts: list[float] = []
    fault_sensors: list[str] = []

    for line in output.splitlines():
        if "|" not in line:
            continue
        cols = [c.strip() for c in line.split("|")]
        if len(cols) < 3:
            continue
        sensor_name = cols[0]
        status_col = cols[2].lower() if len(cols) >= 3 else ""
        reading_col = cols[-1]

        if status_col in ("cr", "nc", "nr", "critical", "non-recoverable"):
            fault_sensors.append(f"{sensor_name}:{status_col}")

        m_temp = _TEMP_VAL_RE.search(reading_col)
        if m_temp:
            val = float(m_temp.group(1))
            if -20.0 < val < 150.0:
                temps.append(val)
        m_rpm = _RPM_VAL_RE.search(reading_col)
        if m_rpm:
            fans_rpm.append(int(float(m_rpm.group(1))))
        m_watts = _WATTS_VAL_RE.search(reading_col)
        if m_watts:
            watts.append(float(m_watts.group(1)))

    return {
        "max_temp_c": round(max(temps), 1) if temps else 0.0,
        "max_fan_rpm": max(fans_rpm) if fans_rpm else 0,
        "power_watts": round(max(watts), 1) if watts else 0.0,
        "fault_sensors": fault_sensors,
    }


def parse_ipmitool_chassis(output: str) -> dict[str, Any]:
    """Parse `ipmitool chassis status` output."""
    power_state = "Unknown"
    power_fault = False
    cooling_fault = False
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, val = [part.strip().lower() for part in line.split(":", 1)]
        if key == "system power":
            power_state = "On" if val == "on" else "Off"
        elif key in ("power overload", "main power fault", "power control fault") and val == "true":
            power_fault = True
        elif key == "cooling/fan fault" and val == "true":
            cooling_fault = True
    return {
        "power_state": power_state,
        "power_fault": power_fault,
        "cooling_fault": cooling_fault,
    }


def parse_ipmitool_sel(output: str) -> list[str]:
    """Parse `ipmitool sel list` entries into normalized log lines."""
    entries: list[str] = []
    for line in output.splitlines():
        clean = line.strip()
        if not clean or "SEL has no entries" in clean:
            continue
        entries.append(clean)
    return entries[-30:]


class IdracAdapter:
    """Strictly read-only multi-vendor BMC telemetry client (Redfish + IPMI v2.0)."""

    def __init__(
        self,
        target: IdracTargetConfig,
        client: httpx.Client | None = None,
        ipmi_runner: Callable[[list[str]], tuple[int, str]] | None = None,
    ) -> None:
        self.target = target
        self._client = client
        self._ipmi_runner = ipmi_runner

    def _auth(self) -> tuple[str, str] | None:
        user = os.environ.get(self.target.username_env, "")
        pwd = os.environ.get(self.target.password_env, "")
        if user and pwd:
            return (user, pwd)
        return None

    def _get_client(self) -> tuple[httpx.Client, bool]:
        if self._client is not None:
            return self._client, False
        return (
            httpx.Client(
                base_url=self.target.url.rstrip("/"),
                verify=self.target.verify_tls,
                auth=self._auth(),
                timeout=8.0,
            ),
            True,
        )

    def _discover_first_member(self, client: httpx.Client, collection_uri: str, fallback: str) -> str:
        """Discover vendor-neutral Redfish member URI (Dell, HPE, Supermicro, Lenovo, OpenBMC)."""
        try:
            resp = client.get(collection_uri)
            if resp.status_code == 200:
                members = resp.json().get("Members", [])
                if members and isinstance(members[0], dict) and members[0].get("@odata.id"):
                    return str(members[0]["@odata.id"])
        except Exception:
            pass
        return fallback

    def _poll_redfish(self) -> TargetHealth:
        client, owns_client = self._get_client()
        try:
            chassis_uri = self._discover_first_member(
                client, "/redfish/v1/Chassis", "/redfish/v1/Chassis/System.Embedded.1"
            )
            system_uri = self._discover_first_member(
                client, "/redfish/v1/Systems", "/redfish/v1/Systems/System.Embedded.1"
            )
            manager_uri = self._discover_first_member(
                client, "/redfish/v1/Managers", "/redfish/v1/Managers/iDRAC.Embedded.1"
            )

            thermal_resp = client.get(f"{chassis_uri.rstrip('/')}/Thermal")
            thermal_resp.raise_for_status()
            thermal: dict[str, Any] = thermal_resp.json()

            power_resp = client.get(f"{chassis_uri.rstrip('/')}/Power")
            power_resp.raise_for_status()
            power: dict[str, Any] = power_resp.json()

            sys_resp = client.get(system_uri)
            sys_resp.raise_for_status()
            system: dict[str, Any] = sys_resp.json()

            sel_logs: list[str] = []
            sel_resp = client.get(f"{manager_uri.rstrip('/')}/LogServices/Sel/Entries")
            if sel_resp.status_code == 200:
                for member in sel_resp.json().get("Members", []):
                    msg = member.get("Message")
                    if msg:
                        sev = member.get("Severity", "OK")
                        created = member.get("Created", "")
                        sel_logs.append(f"{created} [{sev}] {msg}".strip())

            temps = [
                float(t["ReadingCelsius"])
                for t in thermal.get("Temperatures", [])
                if t.get("ReadingCelsius") is not None
            ]
            max_temp = max(temps) if temps else 0.0
            fans_rpm = [
                int(f["Reading"])
                for f in thermal.get("Fans", [])
                if f.get("Reading") is not None
            ]
            max_fan_rpm = max(fans_rpm) if fans_rpm else 0

            watts_list = [
                float(pc["PowerConsumedWatts"])
                for pc in power.get("PowerControl", [])
                if pc.get("PowerConsumedWatts") is not None
            ]
            power_watts = sum(watts_list)
            psu_issues = [
                psu.get("Name", "PSU")
                for psu in power.get("PowerSupplies", [])
                if str(psu.get("Status", {}).get("Health", "OK")).upper() != "OK"
            ]

            sys_health = str(system.get("Status", {}).get("Health", "OK")).upper()
            power_state = str(system.get("PowerState", "On"))

            status = HealthStatus.HEALTHY
            reasons: list[str] = []
            if max_temp >= self.target.temp_crit_c or sys_health == "CRITICAL" or psu_issues:
                status = HealthStatus.CRITICAL
                if max_temp >= self.target.temp_crit_c:
                    reasons.append(f"max_temp={max_temp:.1f}C >= crit {self.target.temp_crit_c:.1f}C")
                if psu_issues:
                    reasons.append(f"PSU fault: {', '.join(psu_issues)}")
                if sys_health == "CRITICAL":
                    reasons.append("system health CRITICAL")
            elif max_temp >= self.target.temp_warn_c or sys_health == "WARNING":
                status = HealthStatus.DEGRADED
                reasons.append(f"max_temp={max_temp:.1f}C / sys={sys_health}")

            summary = (
                "; ".join(reasons)
                if reasons
                else f"redfish power={power_state} {power_watts:.0f}W max_temp={max_temp:.1f}C fan={max_fan_rpm}rpm"
            )
            return TargetHealth(
                target_id=self.target.name,
                source="idrac",
                status=status,
                summary=summary,
                metrics={
                    "transport": "redfish",
                    "max_temp_c": round(max_temp, 1),
                    "power_watts": round(power_watts, 1),
                    "max_fan_rpm": max_fan_rpm,
                    "power_state": power_state,
                    "psu_fault_count": len(psu_issues),
                },
                logs=sel_logs,
                details={
                    "model": system.get("Model", "Redfish BMC"),
                    "manufacturer": system.get("Manufacturer", self.target.vendor),
                    "system_health": sys_health,
                    "psu_issues": psu_issues,
                },
            )
        except Exception as exc:
            return TargetHealth(
                target_id=self.target.name,
                source="idrac",
                status=HealthStatus.UNKNOWN,
                summary=f"redfish unreachable: {exc}",
            )
        finally:
            if owns_client:
                client.close()

    def _run_readonly_ipmi(self, key: str) -> str:
        subcmd = _READONLY_IPMI_SUBCOMMANDS[key]
        if self._ipmi_runner is not None:
            rc, out = self._ipmi_runner(subcmd)
            return out if rc == 0 else ""

        host = self.target.ipmitool_host or ""
        user = os.environ.get(self.target.username_env, "")
        pwd = os.environ.get(self.target.password_env, "")
        if not host:
            raise ValueError("ipmitool_host is required for transport='ipmi'")
        cmd = ["ipmitool", "-I", "lanplus", "-H", host]
        if user:
            cmd.extend(["-U", user])
        env = dict(os.environ)
        if pwd:
            cmd.append("-E")
            env["IPMI_PASSWORD"] = pwd
        cmd.extend(subcmd)
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10, check=False)
        return proc.stdout if proc.returncode == 0 else ""

    def _poll_ipmi(self) -> TargetHealth:
        try:
            sdr_out = "\n".join(
                [
                    self._run_readonly_ipmi("sdr_temp"),
                    self._run_readonly_ipmi("sdr_fan"),
                    self._run_readonly_ipmi("sdr_current"),
                ]
            )
            chassis_out = self._run_readonly_ipmi("chassis")
            sel_out = self._run_readonly_ipmi("sel")

            sdr = parse_ipmitool_sdr(sdr_out)
            chassis = parse_ipmitool_chassis(chassis_out)
            sel_logs = parse_ipmitool_sel(sel_out)

            max_temp = float(sdr["max_temp_c"])
            status = HealthStatus.HEALTHY
            reasons: list[str] = []
            if (
                max_temp >= self.target.temp_crit_c
                or chassis["power_fault"]
                or chassis["cooling_fault"]
                or sdr["fault_sensors"]
            ):
                status = HealthStatus.CRITICAL
                if max_temp >= self.target.temp_crit_c:
                    reasons.append(f"max_temp={max_temp:.1f}C >= crit {self.target.temp_crit_c:.1f}C")
                if chassis["power_fault"]:
                    reasons.append("IPMI power fault")
                if chassis["cooling_fault"]:
                    reasons.append("IPMI cooling/fan fault")
                if sdr["fault_sensors"]:
                    reasons.append(f"sensors: {', '.join(sdr['fault_sensors'][:4])}")
            elif max_temp >= self.target.temp_warn_c:
                status = HealthStatus.DEGRADED
                reasons.append(f"max_temp={max_temp:.1f}C >= warn {self.target.temp_warn_c:.1f}C")

            summary = (
                "; ".join(reasons)
                if reasons
                else (
                    f"ipmi power={chassis['power_state']} {sdr['power_watts']:.0f}W "
                    f"max_temp={max_temp:.1f}C fan={sdr['max_fan_rpm']}rpm"
                )
            )
            return TargetHealth(
                target_id=self.target.name,
                source="idrac",
                status=status,
                summary=summary,
                metrics={
                    "transport": "ipmi",
                    "max_temp_c": max_temp,
                    "power_watts": float(sdr["power_watts"]),
                    "max_fan_rpm": int(sdr["max_fan_rpm"]),
                    "power_state": str(chassis["power_state"]),
                    "fault_sensor_count": len(sdr["fault_sensors"]),
                },
                logs=sel_logs,
                details={"chassis": chassis, "vendor": self.target.vendor},
            )
        except Exception as exc:
            return TargetHealth(
                target_id=self.target.name,
                source="idrac",
                status=HealthStatus.UNKNOWN,
                summary=f"ipmi unreachable: {exc}",
            )

    def poll(self) -> TargetHealth:
        """Poll BMC telemetry via strictly read-only Redfish or IPMI v2.0."""
        if self.target.transport == "ipmi":
            return self._poll_ipmi()
        return self._poll_redfish()
