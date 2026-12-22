"""OS plugins: extra, read-only facts about the machine ClawOps itself runs on, for any operating system.

A plugin knows one OS family (Linux, Windows, macOS, the BSDs, or a portable fallback) and returns:

* `facts`: labelled, typed values for people to read (OS version, uptime, memory, disk, battery, reboot pending).
  The type (`bytes`, `duration`, `percent`, `count`, `temp`, `text`, `flag`) lets the dashboard show them in the
  units each person chose, instead of a pre-formatted string.
* `metrics`: numbers for dials and graphs, using the same keys the rest of ClawOps already understands.

Rules every plugin follows: read only; fixed argument lists, never a shell; short timeouts; never raise (a fact that
cannot be read is simply absent); every string is cleaned and length-limited. Plugins are built in. ClawOps does not
load code from a folder or the network, because that would let a file on disk run as the monitoring user.

This reports on the monitoring machine itself. For another Linux server, use `clawops-node`. For other devices, see
`generic_targets`. Plugins cannot reach into a remote Windows or macOS machine.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

FACT_KINDS = ("text", "bytes", "duration", "percent", "count", "temp", "flag")
MAX_TEXT = 80


def plain(value: object, limit: int = MAX_TEXT) -> str:
    """Strip control characters and bound length. OS strings are not trusted."""
    from clawops.osinfo.textsafe import clean_text       # escape sequences and invisible characters go before anything is checked
    return clean_text(value, 10**6).strip()[:limit]


def check_fact(f: object) -> dict | None:
    """One fact from an untrusted source: known kind, sane value, cleaned and bounded text. None if unusable."""
    if not isinstance(f, dict) or f.get("kind") not in FACT_KINDS or not isinstance(f.get("key"), str) or not plain(f["key"], 40):
        return None
    kind, value = f["kind"], f.get("value")
    if kind == "text":
        value = plain(value) if isinstance(value, str) else ""
        if not value:
            return None
    elif kind == "flag":
        if not isinstance(value, bool):
            return None
    else:
        floor, ceiling = (-100, 300) if kind == "temp" else (0, 1e18)
        if type(value) not in (int, float) or value != value or not (floor <= value <= ceiling):
            return None
    return {"key": plain(f["key"], 40), "label": plain(f.get("label", ""), 40), "kind": kind, "value": value}


@dataclass
class Reading:
    facts: list[dict] = field(default_factory=list)
    metrics: dict[str, float | int | str | bool] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)       # things that make the host "degraded"
    critical: list[str] = field(default_factory=list)       # things that make it "critical"

    def fact(self, key: str, label: str, kind: str, value: object) -> None:
        if value is None or kind not in FACT_KINDS:
            return
        if kind == "text":
            value = plain(value)
            if not value:
                return
        elif kind == "flag":
            value = bool(value)
        else:
            try:
                value = float(value)
            except (TypeError, ValueError):
                return
            if value != value or value in (float("inf"), float("-inf")) or value < -1e15 or value > 1e18:
                return
        self.facts.append({"key": plain(key, 40), "label": plain(label, 40), "kind": kind, "value": value})


class Host:
    """How a plugin touches the machine. Tests replace it with canned data."""

    def read(self, path: str, limit: int = 262144) -> str | None:
        try:
            with open(path, "rb") as fh:
                return fh.read(limit).decode("utf-8", "replace")
        except OSError:
            return None

    def exists(self, path: str) -> bool:
        return Path(path).exists()

    def glob(self, pattern: str) -> list[str]:
        p = Path(pattern)
        try:
            return sorted(str(x) for x in p.parent.glob(p.name))
        except OSError:
            return []

    # Only system folders: a writable folder earlier on PATH must not be able to supply a fake `sysctl`.
    SYSTEM_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin")
    BUDGET_S = 8.0           # total time all commands of one poll may take
    MAX_OUTPUT = 262144

    def __init__(self) -> None:
        self._spent = 0.0

    def reset(self) -> None:
        self._spent = 0.0

    def _find(self, name: str) -> str | None:
        if os.name == "nt":
            # Never PATH and never the current folder: only the system's own programs.
            root = os.environ.get("SystemRoot") or r"C:\Windows"
            candidate = os.path.join(root, "System32", name + ".exe")
            return candidate if os.path.isfile(candidate) else None
        for folder in self.SYSTEM_DIRS:
            candidate = os.path.join(folder, name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        return None

    def run(self, argv: list[str], timeout: float = 4.0) -> str | None:
        left = self.BUDGET_S - self._spent
        if left <= 0.2:
            return None
        exe = self._find(argv[0])
        if not exe:
            return None
        started = time.monotonic()
        try:
            proc = subprocess.run([exe, *argv[1:]], capture_output=True, text=True, timeout=min(timeout, left),
                                  check=False, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            return None
        finally:
            self._spent += time.monotonic() - started
        return proc.stdout[: self.MAX_OUTPUT] if proc.returncode == 0 else None

    def disk(self, path: str) -> tuple[int, int] | None:
        try:
            u = shutil.disk_usage(path)
            return u.total, u.used
        except OSError:
            return None


class Plugin:
    name = "base"
    platforms: tuple[str, ...] = ()

    def collect(self, host: Host) -> Reading:       # pragma: no cover - interface
        raise NotImplementedError


def pct(part: float, whole: float) -> float | None:
    return round(100.0 * part / whole, 1) if whole and whole > 0 else None


def common(host: Host, r: Reading, root: str) -> None:
    """Facts every OS can give through the standard library."""
    import platform
    r.fact("cpus", "CPU cores", "count", os.cpu_count())
    r.fact("arch", "Architecture", "text", platform.machine())
    d = host.disk(root)
    if d:
        total, used = d
        r.fact("disk_total", "Main disk size", "bytes", total)
        r.fact("disk_used", "Main disk used", "bytes", used)
        p = pct(used, total)
        if p is not None:
            r.fact("disk_pct", "Main disk used", "percent", p)
            r.metrics["disk_root_pct"] = p


def select(platform_name: str | None = None) -> Plugin:
    """The plugin for this OS (or for `platform_name`, which is a `sys.platform` value)."""
    from clawops.osinfo import bsd, linux, macos, portable, windows
    name = (platform_name or sys.platform).lower()
    for plugin in (linux.Linux(), windows.Windows(), macos.MacOS(), bsd.BSD()):
        if any(name.startswith(p) for p in plugin.platforms):
            return plugin
    return portable.Portable()


def all_plugins() -> list[Plugin]:
    from clawops.osinfo import bsd, linux, macos, portable, windows
    return [linux.Linux(), windows.Windows(), macos.MacOS(), bsd.BSD(), portable.Portable()]


ProgressFn = Callable[[str], None]
