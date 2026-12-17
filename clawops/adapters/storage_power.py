"""Read-only storage, hardware RAID (PERC/MegaRAID), SMART, and UPS power parsers (fail-closed)."""

from __future__ import annotations

import json
from typing import Any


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
    return {
        "status": raw_status,
        "on_battery": on_battery,
        "low_battery": low_battery,
        "battery_charge_pct": charge,
        "battery_runtime_s": runtime_s,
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
