"""Read-only storage, hardware RAID (PERC/MegaRAID), SMART, and UPS power parsers."""

from __future__ import annotations

import json
from typing import Any


def parse_upsc_output(output: str) -> dict[str, Any]:
    """Parse `upsc <ups>@localhost` NUT output for UPS online/on-battery update gating."""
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
    charge = float(kv["battery.charge"]) if "battery.charge" in kv else None
    runtime_s = float(kv["battery.runtime"]) if "battery.runtime" in kv else None
    return {
        "status": raw_status,
        "on_battery": on_battery,
        "low_battery": low_battery,
        "battery_charge_pct": charge,
        "battery_runtime_s": runtime_s,
    }


def parse_perccli_json(raw_json: str) -> dict[str, Any]:
    """Parse `perccli /call show J` or `storcli /call show J` read-only JSON."""
    data = json.loads(raw_json)
    degraded_vds: list[str] = []
    failed_pds: list[str] = []
    bbu_issues: list[str] = []

    for ctrl in data.get("Controllers", []):
        resp = ctrl.get("Response Data", {})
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

    healthy = not (degraded_vds or failed_pds or bbu_issues)
    return {
        "healthy": healthy,
        "degraded_vds": degraded_vds,
        "failed_pds": failed_pds,
        "bbu_issues": bbu_issues,
    }


def parse_smartctl_json(raw_json: str) -> dict[str, Any]:
    """Parse `smartctl -a -j /dev/<disk>` read-only JSON across NVMe & SATA/SAS."""
    data = json.loads(raw_json)
    passed = bool(data.get("smart_status", {}).get("passed", True))
    temp_c = data.get("temperature", {}).get("current")
    nvme_log = data.get("nvme_smart_health_information_log", {})
    pct_used = nvme_log.get("percentage_used")
    media_errors = int(nvme_log.get("media_errors", 0))

    reallocated = 0
    for attr in data.get("ata_smart_attributes", {}).get("table", []):
        if attr.get("name") in ("Reallocated_Sector_Ct", "Current_Pending_Sector"):
            reallocated += int(attr.get("raw", {}).get("value", 0))

    return {
        "passed": passed,
        "temp_c": float(temp_c) if temp_c is not None else None,
        "percentage_used": int(pct_used) if pct_used is not None else None,
        "media_errors": media_errors,
        "reallocated_sectors": reallocated,
        "healthy": passed and media_errors == 0 and reallocated == 0,
    }
