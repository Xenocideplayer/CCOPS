"""Windows plugin: Win32 calls through ctypes and the registry. Standard library only, no admin rights."""

from __future__ import annotations

import os
import platform
import sys

from clawops.osinfo import Host, Plugin, Reading, common, pct


def _memory() -> tuple[int, int] | None:
    import ctypes

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong)]
    st = MEMORYSTATUSEX()
    st.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
        return None
    return int(st.ullTotalPhys), int(st.ullAvailPhys)


def _uptime() -> float | None:
    import ctypes
    k = ctypes.windll.kernel32
    k.GetTickCount64.restype = ctypes.c_ulonglong
    return k.GetTickCount64() / 1000.0


def _battery() -> tuple[int | None, bool | None]:
    """-> (percent or None when unknown/no battery, on_ac or None)."""
    import ctypes

    class SYSTEM_POWER_STATUS(ctypes.Structure):
        _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                    ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                    ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]
    s = SYSTEM_POWER_STATUS()
    if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s)):
        return None, None
    no_battery = bool(s.BatteryFlag & 128) or s.BatteryFlag == 255
    pctv = None if no_battery or s.BatteryLifePercent > 100 else int(s.BatteryLifePercent)
    return pctv, (None if s.ACLineStatus == 255 else s.ACLineStatus == 1)


def _reboot_pending() -> bool | None:
    try:
        import winreg
    except ImportError:
        return None
    keys = (r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")
    for key in keys:
        try:
            winreg.CloseKey(winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY))
            return True
        except OSError:
            continue
    try:   # files queued to be replaced at the next start
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            value, _ = winreg.QueryValueEx(k, "PendingFileRenameOperations")
            return bool(value)
    except OSError:
        return False


class Windows(Plugin):
    name = "windows"
    platforms = ("win32", "cygwin", "msys")

    def collect(self, host: Host) -> Reading:
        r = Reading()
        build = platform.version()
        try:
            major = f"Windows {'11' if int(build.split('.')[2]) >= 22000 else platform.release()}"
        except (IndexError, ValueError):
            major = f"Windows {platform.release()}"
        r.fact("os", "Operating system", "text", major)
        r.fact("build", "Build", "text", build)
        if sys.platform == "win32":
            try:
                up = _uptime()
                r.fact("uptime", "Uptime", "duration", up)
                r.metrics["uptime_s"] = int(up or 0)
            except Exception:  # noqa: BLE001 - a fact we cannot read is simply absent
                pass
            try:
                mem = _memory()
                if mem:
                    total, avail = mem
                    r.fact("mem_total", "Memory installed", "bytes", total)
                    r.fact("mem_used", "Memory in use", "bytes", total - avail)
                    p = pct(total - avail, total)
                    if p is not None:
                        r.fact("mem_pct", "Memory in use", "percent", p)
                        r.metrics["mem_pct"] = p
            except Exception:  # noqa: BLE001
                pass
            try:
                cap, ac = _battery()
                if cap is not None:
                    r.fact("battery", "Battery", "percent", cap)
                    r.metrics["battery_charge_pct"] = cap
                if ac is not None:
                    r.fact("on_ac", "On mains power", "flag", ac)
            except Exception:  # noqa: BLE001
                pass
            try:
                pending = _reboot_pending()
                if pending is not None:
                    r.fact("reboot", "Restart needed", "flag", pending)
                    if pending:
                        r.problems.append("restart needed")
            except Exception:  # noqa: BLE001
                pass
        common(host, r, os.environ.get("SystemDrive", "C:") + "\\")
        return r
