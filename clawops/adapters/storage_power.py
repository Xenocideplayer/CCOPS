"""Read-only storage, hardware RAID (PERC/MegaRAID), SMART, and UPS power parsers (fail-closed)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Callable

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.config import StorageProbeConfig, UpsTargetConfig
from clawops.safe_which import which as _which_on_path

_UPS_SPEC_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._:-]+$")
_DEV_PATH_RE = re.compile(r"^/dev/[a-zA-Z0-9_-]{1,32}$")
_ALLOWED_PERCCLI_BINS = frozenset({"perccli", "perccli64", "storcli", "storcli64"})
_SYSTEM_BIN_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/opt/MegaRAID/perccli:/opt/MegaRAID/storcli"
_UPS_KNOWN_STATUS_TOKENS = frozenset({"OL", "OB", "LB", "HB", "RB", "CHRG", "DISCHRG", "BYPASS", "CAL", "OFF", "OVER", "TRIM", "BOOST", "FSD"})


def _resolve_system_bin(name: str) -> str | None:
    """Resolve probe binary strictly from trusted system directories (absolute PATH entries on Windows), never cwd."""
    if "/" in name or "\\" in name:
        return None
    if sys.platform == "win32":  # shutil.which would try the current directory first
        return _which_on_path(name)
    return shutil.which(name, path=_SYSTEM_BIN_PATH)


def _default_probe_run(cmd: list[str]) -> tuple[int, str]:
    if not cmd:
        return 127, "empty command"
    resolved = _resolve_system_bin(cmd[0]) if not os.path.isabs(cmd[0]) else cmd[0]
    if not resolved:
        return 127, f"{cmd[0]} not found in system directories"
    try:
        proc = subprocess.run([resolved, *cmd[1:]], capture_output=True, text=True, timeout=10, check=False)
        return proc.returncode, (proc.stdout or proc.stderr or "").strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return 127, str(exc)


def _safe_float(raw: str | None) -> float | None:
    if raw is None:
        return None
    try:
        return float(raw.strip())
    except (ValueError, TypeError):
        return None


def parse_upsc_output(output: str) -> dict[str, Any]:
    """Parse `upsc <ups>@localhost` NUT output safely even with 'n/a' fields (Audit #6 D8)."""
    kv: dict[str, str] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kv[k.strip().lower()] = v.strip()

    raw_status = kv.get("ups.status", "UNKNOWN").upper()
    tokens = set(raw_status.split())
    on_battery = "OB" in tokens
    low_battery = "LB" in tokens
    charge = _safe_float(kv.get("battery.charge"))
    runtime_s = _safe_float(kv.get("battery.runtime"))
    load_pct = _safe_float(kv.get("ups.load"))
    realpower = _safe_float(kv.get("ups.realpower"))
    apparent_va = _safe_float(kv.get("ups.power"))      # volt-amps: higher than the watts by the power factor
    estimated = False
    if realpower is None:
        nominal = _safe_float(kv.get("ups.realpower.nominal"))
        if load_pct is not None and nominal is not None and nominal > 0:
            realpower = round((load_pct / 100.0) * nominal, 1)
            estimated = True
    input_v = _safe_float(kv.get("input.voltage"))
    output_v = _safe_float(kv.get("output.voltage"))
    return {
        "status": raw_status,
        "on_battery": on_battery,
        "low_battery": low_battery,
        "battery_charge_pct": charge,
        "battery_runtime_s": runtime_s,
        "power_watts": round(realpower, 1) if realpower is not None and realpower >= 0 else None,
        "power_watts_estimated": estimated,
        "apparent_power_va": round(apparent_va, 1) if apparent_va is not None and apparent_va >= 0 else None,
        "ups_load_pct": round(load_pct, 1) if load_pct is not None and 0 <= load_pct <= 200 else None,
        "input_voltage": round(input_v, 1) if input_v is not None and input_v >= 0 else None,
        "output_voltage": round(output_v, 1) if output_v is not None and output_v >= 0 else None,
        "model": kv.get("ups.model", "")[:64],
    }


def parse_perccli_json(raw_json: str) -> dict[str, Any]:
    """Parse `perccli /call show J` or `storcli /call show J` read-only JSON (Audit #6 D9)."""
    data = json.loads(raw_json)
    controllers = data.get("Controllers") if isinstance(data, dict) else None
    if not isinstance(controllers, list) or not controllers:
        return {
            "healthy": False,
            "degraded_vds": [],
            "failed_pds": [],
            "bbu_issues": ["no controllers in perccli response"],
        }

    degraded_vds: list[str] = []
    failed_pds: list[str] = []
    bbu_issues: list[str] = []
    cmd_failures: list[str] = []

    for ctrl in controllers:
        if not isinstance(ctrl, dict):
            cmd_failures.append("invalid controller entry")
            continue
        cmd_status = ctrl.get("Command Status")
        if isinstance(cmd_status, dict):
            st = str(cmd_status.get("Status", "")).lower()
            if st and st != "success":
                cmd_failures.append(str(cmd_status.get("Description", st)))
                continue
        resp = ctrl.get("Response Data")
        if not isinstance(resp, dict):
            cmd_failures.append("missing Response Data")
            continue
        for vd in resp.get("VD LIST", []):
            state = str(vd.get("State", "Optl"))
            if state.lower() not in ("optl", "optimal"):
                degraded_vds.append(f"{vd.get('DG/VD', 'vd')}:{state}")
        for pd in resp.get("PD LIST", []):
            state = str(pd.get("State", "Onln"))
            if state.lower() not in ("onln", "online", "ugood", "dhs", "ghs"):
                failed_pds.append(f"{pd.get('EID:Slt', 'pd')}:{state}")
        for bbu in resp.get("BBU_Info", []) + resp.get("Cachevault_Info", []):
            state = str(bbu.get("State", "Optimal"))
            if state.lower() not in ("optimal", "ok"):
                bbu_issues.append(state)

    healthy = not (degraded_vds or failed_pds or bbu_issues or cmd_failures)
    return {
        "healthy": healthy,
        "degraded_vds": degraded_vds,
        "failed_pds": failed_pds,
        "bbu_issues": bbu_issues,
        "command_failures": cmd_failures,
    }


def parse_smartctl_json(raw_json: str) -> dict[str, Any]:
    """Parse `smartctl -a -j /dev/<disk>` JSON across NVMe & SATA/SAS (Audit #6 D9b, D9c)."""
    data = json.loads(raw_json)
    if not isinstance(data, dict):
        return {
            "passed": False,
            "temp_c": None,
            "percentage_used": None,
            "media_errors": 0,
            "reallocated_sectors": 0,
            "healthy": False,
        }

    smartctl_meta = data.get("smartctl") if isinstance(data.get("smartctl"), dict) else {}
    exit_status = int(smartctl_meta.get("exit_status", 0) or 0)
    smart_status_obj = data.get("smart_status")
    has_smart_status = isinstance(smart_status_obj, dict) and "passed" in smart_status_obj
    passed = bool(smart_status_obj.get("passed")) if has_smart_status else False

    temp_c = (data.get("temperature") or {}).get("current")
    nvme_log = data.get("nvme_smart_health_information_log") or {}
    pct_used = nvme_log.get("percentage_used")
    media_errors = int(nvme_log.get("media_errors", 0) or 0)

    reallocated = 0
    for attr in (data.get("ata_smart_attributes") or {}).get("table", []):
        if attr.get("name") in ("Reallocated_Sector_Ct", "Current_Pending_Sector"):
            reallocated += int((attr.get("raw") or {}).get("value", 0) or 0)

    nvme_eol = pct_used is not None and int(pct_used) >= 100
    healthy = (
        exit_status == 0
        and has_smart_status
        and passed
        and media_errors == 0
        and reallocated == 0
        and not nvme_eol
    )
    return {
        "passed": passed,
        "temp_c": float(temp_c) if temp_c is not None else None,
        "percentage_used": int(pct_used) if pct_used is not None else None,
        "media_errors": media_errors,
        "reallocated_sectors": reallocated,
        "healthy": healthy,
    }


class UpsAdapter:
    """Read-only NUT (`upsc`) UPS power monitor (P1-1)."""

    def __init__(
        self,
        target: UpsTargetConfig,
        run_fn: Callable[[list[str]], tuple[int, str]] | None = None,
    ) -> None:
        self.target = target
        self._run = run_fn or _default_probe_run

    def poll(self) -> TargetHealth:
        spec = self.target.ups_spec.strip()
        if not _UPS_SPEC_RE.match(spec) or spec.startswith("-"):
            return TargetHealth(
                target_id=self.target.name,
                source="ups",
                status=HealthStatus.UNKNOWN,
                summary=f"invalid ups_spec: {spec!r}",
                metrics={"on_battery": False},
            )
        rc, out = self._run(["upsc", spec])
        if rc != 0 or not out.strip():
            return TargetHealth(
                target_id=self.target.name,
                source="ups",
                status=HealthStatus.UNKNOWN,
                summary=f"upsc probe failed (rc={rc})",
                metrics={"on_battery": False},
            )
        parsed = parse_upsc_output(out)
        on_battery = bool(parsed["on_battery"])
        low_battery = bool(parsed["low_battery"])
        raw_status = str(parsed["status"])
        charge = parsed["battery_charge_pct"]
        runtime = parsed["battery_runtime_s"]

        safe_tokens = [tok for tok in raw_status.split() if tok in _UPS_KNOWN_STATUS_TOKENS]
        safe_status_str = " ".join(safe_tokens) if safe_tokens else "UNKNOWN"
        if raw_status == "UNKNOWN" or not safe_tokens:
            status = HealthStatus.UNKNOWN
            summary = "ups.status missing or unrecognized in upsc output"
        elif low_battery:
            status = HealthStatus.CRITICAL
            summary = f"UPS LOW BATTERY ({safe_status_str}, charge={charge}%) — lockdown active"
        elif on_battery:
            status = HealthStatus.DEGRADED
            summary = f"UPS ON BATTERY ({safe_status_str}, charge={charge}%, runtime={runtime}s) — updates deferred"
        else:
            status = HealthStatus.HEALTHY
            summary = f"UPS online ({safe_status_str}, charge={charge}%)"

        metrics: dict[str, float | int | str | bool] = {
            "ups_status": safe_status_str,
            "on_battery": on_battery,
            "low_battery": low_battery,
        }
        if charge is not None:
            metrics["battery_charge_pct"] = charge
        if runtime is not None:
            metrics["battery_runtime_s"] = runtime
        if parsed.get("power_watts") is not None:
            metrics["power_watts"] = parsed["power_watts"]
            metrics["power_watts_estimated"] = bool(parsed["power_watts_estimated"])
        if parsed.get("apparent_power_va") is not None:
            metrics["apparent_power_va"] = parsed["apparent_power_va"]
        if parsed.get("ups_load_pct") is not None:
            metrics["ups_load_pct"] = parsed["ups_load_pct"]
        if parsed.get("input_voltage") is not None:
            metrics["input_voltage"] = parsed["input_voltage"]
        if parsed.get("output_voltage") is not None:
            metrics["output_voltage"] = parsed["output_voltage"]

        return TargetHealth(
            target_id=self.target.name,
            source="ups",
            status=status,
            summary=summary,
            metrics=metrics,
            details=parsed,
        )


class StorageAdapter:
    """Opt-in read-only PERC/MegaRAID (`perccli`) and NVMe/SATA SMART (`smartctl`) adapter (P1-2)."""

    def __init__(
        self,
        target: StorageProbeConfig,
        run_fn: Callable[[list[str]], tuple[int, str]] | None = None,
    ) -> None:
        self.target = target
        self._run = run_fn or _default_probe_run

    def poll(self) -> TargetHealth:
        issues: list[str] = []
        probe_errors: list[str] = []
        probes_succeeded = 0
        details: dict[str, Any] = {}

        if self.target.check_perccli:
            if self.target.perccli_bin not in _ALLOWED_PERCCLI_BINS:
                probe_errors.append(f"unsupported perccli binary: {self.target.perccli_bin!r}")
            else:
                rc, out = self._run([self.target.perccli_bin, "/call", "show", "J"])
                if rc != 0 or not out.strip():
                    probe_errors.append(f"{self.target.perccli_bin} failed (rc={rc})")
                else:
                    try:
                        raid = parse_perccli_json(out)
                        probes_succeeded += 1
                        details["raid"] = raid
                        if not raid["healthy"]:
                            parts = (
                                raid.get("degraded_vds", [])
                                + raid.get("failed_pds", [])
                                + raid.get("bbu_issues", [])
                                + raid.get("command_failures", [])
                            )
                            issues.append(f"RAID unhealthy ({', '.join(parts) or 'unknown'})")
                    except (ValueError, TypeError) as exc:
                        probe_errors.append(f"perccli invalid JSON: {exc}")

        smart_results: dict[str, Any] = {}
        for dev in self.target.smart_devices:
            clean_dev = dev.strip()
            if not _DEV_PATH_RE.match(clean_dev):
                probe_errors.append(f"invalid device path: {clean_dev!r}")
                continue
            rc, out = self._run(["smartctl", "-a", "-j", clean_dev])
            if not out.strip():
                probe_errors.append(f"smartctl {clean_dev} empty output (rc={rc})")
                continue
            try:
                smart = parse_smartctl_json(out)
                probes_succeeded += 1
                smart_results[clean_dev] = smart
                if not smart["healthy"]:
                    issues.append(
                        f"SMART unhealthy on {clean_dev} "
                        f"(passed={smart['passed']}, used={smart['percentage_used']}%, "
                        f"media_err={smart['media_errors']}, realloc={smart['reallocated_sectors']})"
                    )
            except (ValueError, TypeError) as exc:
                probe_errors.append(f"smartctl {clean_dev} invalid JSON: {exc}")

        if smart_results:
            details["smart"] = smart_results

        if issues:
            status = HealthStatus.CRITICAL
            summary = "; ".join(issues + probe_errors)
        elif probes_succeeded == 0:
            status = HealthStatus.UNKNOWN
            summary = "; ".join(probe_errors) if probe_errors else "no storage probes configured"
        elif probe_errors:
            status = HealthStatus.DEGRADED
            summary = "; ".join(probe_errors)
        else:
            status = HealthStatus.HEALTHY
            summary = f"storage healthy ({probes_succeeded} probe(s) passed)"

        return TargetHealth(
            target_id=self.target.name,
            source="storage",
            status=status,
            summary=summary,
            metrics={
                "probes_succeeded": probes_succeeded,
                "issue_count": len(issues),
                "error_count": len(probe_errors),
            },
            details=details,
        )
