"""Fallback for any other OS (Solaris, AIX, Haiku ...): only what Python itself can say."""

from __future__ import annotations

import os
import platform

from clawops.osinfo import Host, Plugin, Reading, common


class Portable(Plugin):
    name = "portable"
    platforms = ()

    def collect(self, host: Host) -> Reading:
        r = Reading()
        r.fact("os", "Operating system", "text", f"{platform.system()} {platform.release()}".strip() or "unknown")
        try:
            load = os.getloadavg()[0]
            r.fact("load", "Load (1 minute)", "text", f"{load:.2f}")
            r.metrics["load_1m"] = load
        except (OSError, AttributeError):
            pass
        common(host, r, os.path.abspath(os.sep))
        return r
