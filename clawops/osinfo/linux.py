"""Linux plugin: /proc, /sys and /etc/os-release. Needs no extra packages and no privileges."""

from __future__ import annotations

import math
import platform
import re

from clawops.osinfo import Host, Plugin, Reading, common, pct


def parse_os_release(text: str | None) -> str | None:
    for line in (text or "").splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return None


def parse_meminfo(text: str | None) -> tuple[int, int] | None:
    """-> (total_bytes, available_bytes)."""
    vals = {}
    for line in (text or "").splitlines():
        m = re.match(r"^(MemTotal|MemAvailable|MemFree|Buffers|Cached):\s+(\d+)\s*kB", line)
        if m:
            vals[m.group(1)] = int(m.group(2)) * 1024
    if "MemTotal" not in vals:
        return None
    avail = vals.get("MemAvailable")
    if avail is None:
        avail = vals.get("MemFree", 0) + vals.get("Buffers", 0) + vals.get("Cached", 0)
    return vals["MemTotal"], min(avail, vals["MemTotal"])


def parse_uptime(text: str | None) -> float | None:
    try:
        value = float((text or "").split()[0])
    except (IndexError, ValueError, OverflowError):
        return None
    return value if math.isfinite(value) and 0 <= value < 1e10 else None


def parse_loadavg(text: str | None) -> tuple[float, float, float] | None:
    try:
        a, b, c = (text or "").split()[:3]
        got = float(a), float(b), float(c)
    except (ValueError, OverflowError):
        return None
    return got if all(math.isfinite(x) and 0 <= x < 1e7 for x in got) else None


def count_failed_units(text: str | None) -> int:
    return sum(1 for line in (text or "").splitlines() if line.strip())


class Linux(Plugin):
    name = "linux"
    platforms = ("linux",)

    def collect(self, host: Host) -> Reading:
        r = Reading()
        r.fact("os", "Operating system", "text", parse_os_release(host.read("/etc/os-release")) or platform.system())
        r.fact("kernel", "Kernel", "text", platform.release())
        up = parse_uptime(host.read("/proc/uptime"))
        if up is not None:
            r.fact("uptime", "Uptime", "duration", up)
            r.metrics["uptime_s"] = int(up)
        load = parse_loadavg(host.read("/proc/loadavg"))
        if load:
            r.fact("load", "Load (1 minute)", "text", f"{load[0]:.2f}")
            r.metrics["load_1m"] = load[0]
        mem = parse_meminfo(host.read("/proc/meminfo"))
        if mem:
            total, avail = mem
            used = total - avail
            r.fact("mem_total", "Memory installed", "bytes", total)
            r.fact("mem_used", "Memory in use", "bytes", used)
            p = pct(used, total)
            if p is not None:
                r.fact("mem_pct", "Memory in use", "percent", p)
                r.metrics["mem_pct"] = p
        common(host, r, "/")
        # temperature: hottest thermal zone, in millidegrees
        temps = []
        for path in host.glob("/sys/class/thermal/thermal_zone*/temp"):
            try:
                t = int((host.read(path) or "").strip()) / 1000.0
            except ValueError:
                continue
            if -40 < t < 160:
                temps.append(t)
        if temps:
            r.fact("temp", "Hottest sensor", "temp", max(temps))
            r.metrics["max_temp_c"] = round(max(temps), 1)
        for path in host.glob("/sys/class/power_supply/BAT*/capacity"):
            try:
                cap = int((host.read(path) or "").strip())
            except ValueError:
                continue
            if 0 <= cap <= 100:
                r.fact("battery", "Battery", "percent", cap)
                r.metrics["battery_charge_pct"] = cap
                break
        reboot = host.exists("/var/run/reboot-required") or host.exists("/run/reboot-required")
        r.fact("reboot", "Restart needed", "flag", reboot)
        if reboot:
            r.problems.append("restart needed")
        failed = host.run(["systemctl", "--failed", "--no-legend", "--plain", "--no-pager"])
        if failed is not None:
            n = count_failed_units(failed)
            r.fact("failed_units", "Failed services", "count", n)
            r.metrics["failed_unit_count"] = n
            if n:
                r.problems.append(f"{n} failed service" + ("s" if n != 1 else ""))
        return r
