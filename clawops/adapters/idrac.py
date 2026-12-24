"""Strictly read-only multi-vendor, multi-generation BMC adapter (DMTF Redfish + IPMI v2.0)."""

from __future__ import annotations

import os
import re
import subprocess
from typing import Any, Callable
from urllib.parse import unquote, urlparse

import httpx

from clawops.adapters.base import HealthStatus, TargetHealth, bounded_get_json
from clawops.config import IdracTargetConfig

_READONLY_IPMI_SUBCOMMANDS: dict[str, list[str]] = {
    "sdr_temp": ["sdr", "type", "Temperature"],
    "sdr_fan": ["sdr", "type", "Fan"],
    "sdr_current": ["sdr", "type", "Current"],
    "chassis": ["chassis", "status"],
    "sel": ["sel", "list", "last", "20"],
}

_TEMP_VAL_RE = re.compile(r"(-?\d{1,6}(?:\.\d{1,4})?)\s*degrees?\s*C", re.I)
_RPM_VAL_RE = re.compile(r"(\d{1,7}(?:\.\d{1,2})?)\s*RPM", re.I)
_WATTS_VAL_RE = re.compile(r"(\d{1,7}(?:\.\d{1,2})?)\s*Watts?", re.I)
_MAX_SDR_COL_LEN = 128
_SYSTEM_BIN_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin")


def _find_ipmitool() -> str | None:
    """Resolve ipmitool from standard system directories only (never CWD on Windows)."""
    if os.name == "nt":
        root = os.environ.get("SystemRoot") or r"C:\Windows"
        candidate = os.path.join(root, "System32", "ipmitool.exe")
        return candidate if os.path.isfile(candidate) else None
    for folder in _SYSTEM_BIN_DIRS:
        candidate = os.path.join(folder, "ipmitool")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


_SAFE_REDFISH_PREFIXES = (
    "/redfish/v1/Chassis/",
    "/redfish/v1/Systems/",
    "/redfish/v1/Managers/",
)


def _is_safe_redfish_relative_path(uri: str) -> bool:
    """Only accept same-host telemetry Redfish paths under Chassis/Systems/Managers (D5 + Wave-1)."""
    clean = uri.strip()
    decoded = unquote(clean)
    for variant in (clean, decoded):
        if (
            not variant.startswith(_SAFE_REDFISH_PREFIXES)
            or variant.startswith("//")
            or ".." in variant
            or "\\" in variant
            or "?" in variant
            or "#" in variant
            or "@" in variant
            or "/Actions/" in variant
            or any(ch.isspace() or ord(ch) < 32 for ch in variant)
        ):
            return False
    parsed = urlparse(clean)
    return not parsed.scheme and not parsed.netloc and not parsed.query and not parsed.fragment


def parse_ipmitool_sdr(output: str) -> dict[str, Any]:
    """Parse real `ipmitool sdr` output (Dell iDRAC 6 R710, HPE, Supermicro)."""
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
        # Cap reading column length before regex search (prevents ReDoS on 20KB digit runs)
        reading_col = cols[-1][:_MAX_SDR_COL_LEN]

        if status_col in ("cr", "nc", "nr", "critical", "non-recoverable"):
            fault_sensors.append(f"{sensor_name}:{status_col}")

        # Audit #6 D2: do NOT silently discard high temperatures >= 150C
        m_temp = _TEMP_VAL_RE.search(reading_col)
        if m_temp:
            val = float(m_temp.group(1))
            if val > -50.0:
                temps.append(val)
        m_rpm = _RPM_VAL_RE.search(reading_col)
        if m_rpm:
            fans_rpm.append(int(float(m_rpm.group(1))))
        m_watts = _WATTS_VAL_RE.search(reading_col)
        if m_watts:
            watts.append(float(m_watts.group(1)))

    return {
        "max_temp_c": round(max(temps), 1) if temps else None,
        "max_fan_rpm": max(fans_rpm) if fans_rpm else None,
        "power_watts": round(max(watts), 1) if watts else None,
        "fault_sensors": fault_sensors,
        "has_readings": bool(temps or fans_rpm or watts or fault_sensors),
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
                trust_env=False,
            ),
            True,
        )

    def _discover_first_member(self, client: httpx.Client, collection_uri: str, fallback: str) -> str:
        """Discover vendor-neutral Redfish member URI, strictly rejecting off-host URLs (D5)."""
        try:
            sc, body = bounded_get_json(client, collection_uri)
            if sc == 200:
                members = body.get("Members", []) if isinstance(body, dict) else []
                if members and isinstance(members[0], dict):
                    candidate = str(members[0].get("@odata.id", ""))
                    if _is_safe_redfish_relative_path(candidate):
                        return candidate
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

            sc_t, thermal = bounded_get_json(client, f"{chassis_uri.rstrip('/')}/Thermal")
            if sc_t >= 400:
                raise httpx.HTTPStatusError(f"HTTP {sc_t}", request=httpx.Request("GET", self.target.url), response=httpx.Response(sc_t))

            sc_p, power = bounded_get_json(client, f"{chassis_uri.rstrip('/')}/Power")
            if sc_p >= 400:
                raise httpx.HTTPStatusError(f"HTTP {sc_p}", request=httpx.Request("GET", self.target.url), response=httpx.Response(sc_p))

            sc_s, system = bounded_get_json(client, system_uri)
            if sc_s >= 400:
                raise httpx.HTTPStatusError(f"HTTP {sc_s}", request=httpx.Request("GET", self.target.url), response=httpx.Response(sc_s))

            if not (isinstance(thermal, dict) and isinstance(power, dict) and isinstance(system, dict)):
                return TargetHealth(
                    target_id=self.target.name,
                    source="idrac",
                    status=HealthStatus.UNKNOWN,
                    summary="redfish returned non-object payload",
                )

            sel_logs: list[str] = []
            sc_sel, sel_body = bounded_get_json(client, f"{manager_uri.rstrip('/')}/LogServices/Sel/Entries")
            if sc_sel == 200 and isinstance(sel_body, dict):
                for member in sel_body.get("Members", [])[:100]:
                    msg = member.get("Message")
                    if msg:
                        sev = member.get("Severity", "OK")
                        created = member.get("Created", "")
                        sel_logs.append(f"{created} [{sev}] {msg}".strip())

            temps = [
                float(t["ReadingCelsius"])
                for t in thermal.get("Temperatures", [])
                if isinstance(t, dict) and t.get("ReadingCelsius") is not None
            ]
            fans_rpm: list[int] = []
            for f in thermal.get("Fans", []):
                if not isinstance(f, dict):
                    continue
                # Dell iDRAC 8 Redfish (Thermal.v1_0_0) uses ReadingRPM; newer BMCs use Reading (+ ReadingUnits).
                raw_rpm = f.get("ReadingRPM")
                if raw_rpm is None:
                    units = str(f.get("ReadingUnits", "RPM")).strip().upper()
                    if units in ("", "RPM"):
                        raw_rpm = f.get("Reading")
                if raw_rpm is not None:
                    try:
                        fans_rpm.append(int(round(float(raw_rpm))))
                    except (TypeError, ValueError):
                        pass
            watts_list = [
                float(pc["PowerConsumedWatts"])
                for pc in power.get("PowerControl", [])
                if isinstance(pc, dict) and pc.get("PowerConsumedWatts") is not None
            ]

            # Audit #6 D4: empty Redfish bodies must NOT default to HEALTHY
            sys_status_obj = system.get("Status") if isinstance(system.get("Status"), dict) else {}
            sys_health_raw = sys_status_obj.get("Health")
            if not temps and not fans_rpm and not watts_list and not sys_health_raw:
                return TargetHealth(
                    target_id=self.target.name,
                    source="idrac",
                    status=HealthStatus.UNKNOWN,
                    summary="redfish returned empty telemetry bodies",
                )

            max_temp = max(temps) if temps else 0.0
            max_fan_rpm = max(fans_rpm) if fans_rpm else 0
            power_watts = sum(watts_list)

            # Audit #6 D3: ignore Absent / NotPresent PSU bays with Health=None
            psu_issues: list[str] = []
            for psu in power.get("PowerSupplies", []):
                if not isinstance(psu, dict):
                    continue
                st = psu.get("Status") or {}
                state_str = str(st.get("State", "")).lower()
                if state_str in ("absent", "notpresent"):
                    continue
                health_val = st.get("Health")
                if health_val is not None and str(health_val).upper() != "OK":
                    psu_issues.append(str(psu.get("Name", "PSU")))

            sys_health = str(sys_health_raw or "UNKNOWN").upper()
            power_state = str(system.get("PowerState", "Unknown"))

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
            elif sys_health == "UNKNOWN" and not temps:
                status = HealthStatus.UNKNOWN
                reasons.append("system health unknown")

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
                    "facts": [
                        {"key": "model", "label": "Hardware", "kind": "text", "value": str(system.get("Model", "Redfish BMC"))[:80]},
                        {"key": "power_state", "label": "Power state", "kind": "text", "value": power_state[:40]},
                        {"key": "fan_count", "label": "Fans detected", "kind": "count", "value": len(fans_rpm)},
                    ],
                },
            )
        except Exception as exc:
            return TargetHealth(
                target_id=self.target.name,
                source="idrac",
                status=HealthStatus.UNKNOWN,
                summary="redfish unreachable",
                logs=[f"redfish poll error: {type(exc).__name__}: {str(exc)[:200]}"],
            )
        finally:
            if owns_client:
                client.close()

    def _run_readonly_ipmi(self, key: str) -> tuple[int, str]:
        subcmd = _READONLY_IPMI_SUBCOMMANDS[key]
        if self._ipmi_runner is not None:
            return self._ipmi_runner(subcmd)

        host = self.target.ipmitool_host or ""
        user = os.environ.get(self.target.username_env, "")
        pwd = os.environ.get(self.target.password_env, "")
        if not host:
            raise ValueError("ipmitool_host is required for transport='ipmi'")
        ipmi_bin = _find_ipmitool()
        if not ipmi_bin:
            return 127, "ipmitool not found in system binary directories"
        cmd = [ipmi_bin, "-I", "lanplus", "-H", host]
        if user:
            cmd.extend(["-U", user])
        env = dict(os.environ)
        if pwd:
            cmd.append("-E")
            env["IPMI_PASSWORD"] = pwd
        cmd.extend(subcmd)
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10, check=False)
        return proc.returncode, proc.stdout

    def _poll_ipmi(self) -> TargetHealth:
        try:
            rc_t, out_t = self._run_readonly_ipmi("sdr_temp")
            rc_f, out_f = self._run_readonly_ipmi("sdr_fan")
            rc_c, out_c = self._run_readonly_ipmi("sdr_current")
            rc_ch, out_ch = self._run_readonly_ipmi("chassis")
            rc_sel, out_sel = self._run_readonly_ipmi("sel")

            # Audit #6 D1: failed ipmitool or completely empty telemetry must NOT report HEALTHY
            if all(rc != 0 for rc in (rc_t, rc_f, rc_c, rc_ch)):
                return TargetHealth(
                    target_id=self.target.name,
                    source="idrac",
                    status=HealthStatus.UNKNOWN,
                    summary="ipmi probes failed (all commands returned non-zero)",
                )

            sdr_out = "\n".join(
                out for rc, out in ((rc_t, out_t), (rc_f, out_f), (rc_c, out_c)) if rc == 0
            )
            sdr = parse_ipmitool_sdr(sdr_out)
            chassis = parse_ipmitool_chassis(out_ch if rc_ch == 0 else "")
            sel_logs = parse_ipmitool_sel(out_sel if rc_sel == 0 else "")

            if not sdr["has_readings"] and chassis["power_state"] == "Unknown":
                return TargetHealth(
                    target_id=self.target.name,
                    source="idrac",
                    status=HealthStatus.UNKNOWN,
                    summary="ipmi returned no sensor or chassis readings",
                )

            max_temp = float(sdr["max_temp_c"]) if sdr["max_temp_c"] is not None else 0.0
            max_fan = int(sdr["max_fan_rpm"]) if sdr["max_fan_rpm"] is not None else 0
            watts = float(sdr["power_watts"]) if sdr["power_watts"] is not None else 0.0

            status = HealthStatus.HEALTHY
            reasons: list[str] = []
            if (
                (sdr["max_temp_c"] is not None and max_temp >= self.target.temp_crit_c)
                or chassis["power_fault"]
                or chassis["cooling_fault"]
                or sdr["fault_sensors"]
            ):
                status = HealthStatus.CRITICAL
                if sdr["max_temp_c"] is not None and max_temp >= self.target.temp_crit_c:
                    reasons.append(f"max_temp={max_temp:.1f}C >= crit {self.target.temp_crit_c:.1f}C")
                if chassis["power_fault"]:
                    reasons.append("IPMI power fault")
                if chassis["cooling_fault"]:
                    reasons.append("IPMI cooling/fan fault")
                if sdr["fault_sensors"]:
                    reasons.append(f"sensors: {', '.join(sdr['fault_sensors'][:4])}")
            elif sdr["max_temp_c"] is not None and max_temp >= self.target.temp_warn_c:
                status = HealthStatus.DEGRADED
                reasons.append(f"max_temp={max_temp:.1f}C >= warn {self.target.temp_warn_c:.1f}C")

            summary = (
                "; ".join(reasons)
                if reasons
                else (
                    f"ipmi power={chassis['power_state']} {watts:.0f}W "
                    f"max_temp={max_temp:.1f}C fan={max_fan}rpm"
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
                    "power_watts": watts,
                    "max_fan_rpm": max_fan,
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
                summary="ipmi unreachable",
                logs=[f"ipmi poll error: {type(exc).__name__}: {str(exc)[:200]}"],
            )

    def poll(self) -> TargetHealth:
        """Poll BMC telemetry via strictly read-only Redfish or IPMI v2.0."""
        if self.target.transport == "ipmi":
            return self._poll_ipmi()
        return self._poll_redfish()
