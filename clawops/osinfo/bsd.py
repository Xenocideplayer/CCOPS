"""FreeBSD, OpenBSD, NetBSD and DragonFly plugin: sysctl and uname."""

from __future__ import annotations

import os
import platform
import time

from clawops.osinfo import Host, Plugin, Reading, common, pct
from clawops.osinfo.macos import parse_boottime


def parse_int(text: str | None) -> int | None:
    try:
        return int((text or "").strip().split()[0])
    except (IndexError, ValueError):
        return None


class BSD(Plugin):
    name = "bsd"
    platforms = ("freebsd", "openbsd", "netbsd", "dragonfly")

    def collect(self, host: Host) -> Reading:
        r = Reading()
        r.fact("os", "Operating system", "text", f"{platform.system()} {platform.release()}")
        up = parse_boottime(host.run(["sysctl", "-n", "kern.boottime"]))
        if up is None:                       # OpenBSD prints a plain epoch number
            epoch = parse_int(host.run(["sysctl", "-n", "kern.boottime"]))
            up = time.time() - epoch if epoch and epoch < time.time() else None
        if up is not None and up >= 0:
            r.fact("uptime", "Uptime", "duration", up)
            r.metrics["uptime_s"] = int(up)
        total = parse_int(host.run(["sysctl", "-n", "hw.physmem"]))
        page = parse_int(host.run(["sysctl", "-n", "hw.pagesize"]))
        free_pages = parse_int(host.run(["sysctl", "-n", "vm.stats.vm.v_free_count"]))   # FreeBSD only
        if total:
            r.fact("mem_total", "Memory installed", "bytes", total)
            if page and free_pages is not None:
                used = max(0, total - free_pages * page)
                r.fact("mem_used", "Memory in use", "bytes", used)
                p = pct(used, total)
                if p is not None:
                    r.fact("mem_pct", "Memory in use", "percent", p)
                    r.metrics["mem_pct"] = p
        try:
            load = os.getloadavg()[0]
            r.fact("load", "Load (1 minute)", "text", f"{load:.2f}")
            r.metrics["load_1m"] = load
        except (OSError, AttributeError):
            pass
        common(host, r, "/")
        return r
