"""macOS plugin: sysctl, vm_stat and pmset (all ship with the OS, none needs privileges)."""

from __future__ import annotations

import platform
import re
import time

from clawops.osinfo import Host, Plugin, Reading, common, pct


def parse_boottime(text: str | None, now: float | None = None) -> float | None:
    """`{ sec = 1700000000, usec = 0 } Tue ...` -> seconds since boot."""
    m = re.search(r"\bsec\s*=\s*(\d{1,12})\b", text or "")
    if not m:
        return None
    up = (now if now is not None else time.time()) - int(m.group(1))
    return up if up >= 0 else None


def parse_vm_stat(text: str | None) -> tuple[int, int] | None:
    """-> (available_bytes, page_size). Available = free + inactive + speculative pages."""
    t = text or ""
    size = re.search(r"page size of (\d+) bytes", t)
    if not size:
        return None
    page = int(size.group(1))
    pages = 0
    for label in ("Pages free", "Pages inactive", "Pages speculative"):
        m = re.search(rf"{label}:\s+(\d+)\.", t)
        if m:
            pages += int(m.group(1))
    return pages * page, page


def parse_pmset_batt(text: str | None) -> tuple[int | None, bool | None]:
    t = text or ""
    m = re.search(r"(\d{1,3})%", t)
    cap = int(m.group(1)) if m and int(m.group(1)) <= 100 else None
    ac = True if "AC Power" in t else False if "Battery Power" in t else None
    return cap, ac


class MacOS(Plugin):
    name = "macos"
    platforms = ("darwin",)

    def collect(self, host: Host) -> Reading:
        r = Reading()
        ver = platform.mac_ver()[0]
        r.fact("os", "Operating system", "text", f"macOS {ver}" if ver else "macOS")
        r.fact("kernel", "Kernel", "text", platform.release())
        up = parse_boottime(host.run(["sysctl", "-n", "kern.boottime"]))
        if up is not None:
            r.fact("uptime", "Uptime", "duration", up)
            r.metrics["uptime_s"] = int(up)
        try:
            total = int((host.run(["sysctl", "-n", "hw.memsize"]) or "").strip())
        except ValueError:
            total = 0
        vm = parse_vm_stat(host.run(["vm_stat"]))
        if total and vm:
            used = max(0, total - vm[0])
            r.fact("mem_total", "Memory installed", "bytes", total)
            r.fact("mem_used", "Memory in use", "bytes", used)
            p = pct(used, total)
            if p is not None:
                r.fact("mem_pct", "Memory in use", "percent", p)
                r.metrics["mem_pct"] = p
        try:
            import os
            load = os.getloadavg()[0]
            r.fact("load", "Load (1 minute)", "text", f"{load:.2f}")
            r.metrics["load_1m"] = load
        except (OSError, AttributeError):
            pass
        cap, ac = parse_pmset_batt(host.run(["pmset", "-g", "batt"]))
        if cap is not None:
            r.fact("battery", "Battery", "percent", cap)
            r.metrics["battery_charge_pct"] = cap
        if ac is not None:
            r.fact("on_ac", "On mains power", "flag", ac)
        common(host, r, "/")
        return r
