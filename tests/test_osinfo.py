"""OS plugins: extra read-only facts about the monitoring machine, for any operating system."""

from __future__ import annotations

import math
import re
import sys
import time
from pathlib import Path

import pytest

from clawops import fleetview, osinfo
from clawops.adapters.base import HealthStatus
from clawops.collector import CollectorEngine
from clawops.config import ClawOpsConfig, OsInfoConfig
from clawops.osinfo import Host, Reading, adapter, bsd, linux, macos
from clawops.store import StateStore

PKG = Path(osinfo.__file__).parent


class FakeHost(Host):
    def __init__(self, files=None, commands=None, disk=(1000, 400)):
        super().__init__()
        self.files, self.commands, self._disk = files or {}, commands or {}, disk

    def read(self, path, limit=262144):
        return self.files.get(path)

    def exists(self, path):
        return path in self.files

    def glob(self, pattern):
        prefix, _, suffix = pattern.partition("*")
        return sorted(p for p in self.files if p.startswith(prefix) and p.endswith(suffix))

    def run(self, argv, timeout=4.0):
        return self.commands.get(" ".join(argv))

    def disk(self, path):
        return self._disk


LINUX_FILES = {
    "/etc/os-release": 'NAME="Sample"\nPRETTY_NAME="Sample Linux 12 (bookworm)"\n',
    "/proc/uptime": "93784.55 300000.00\n",
    "/proc/loadavg": "0.52 0.40 0.31 1/200 1234\n",
    "/proc/meminfo": "MemTotal:       32768000 kB\nMemFree: 1000 kB\nMemAvailable:   16384000 kB\nBuffers: 5 kB\n",
    "/sys/class/thermal/thermal_zone0/temp": "41000\n",
    "/sys/class/thermal/thermal_zone1/temp": "55500\n",
    "/sys/class/power_supply/BAT0/capacity": "87\n",
}


def by_key(r: Reading) -> dict:
    return {f["key"]: f for f in r.facts}


def test_linux_plugin_reads_proc_and_sys():
    r = linux.Linux().collect(FakeHost(LINUX_FILES, {"systemctl --failed --no-legend --plain --no-pager": ""}))
    f = by_key(r)
    assert f["os"]["value"] == "Sample Linux 12 (bookworm)"
    assert f["uptime"]["value"] == pytest.approx(93784.55) and r.metrics["uptime_s"] == 93784
    assert f["mem_total"]["value"] == 32768000 * 1024 and f["mem_pct"]["value"] == 50.0
    assert r.metrics["mem_pct"] == 50.0 and r.metrics["max_temp_c"] == 55.5
    assert r.metrics["battery_charge_pct"] == 87 and r.metrics["disk_root_pct"] == 40.0
    assert f["reboot"]["value"] is False and f["failed_units"]["value"] == 0
    assert r.problems == []


def test_linux_flags_restart_and_failed_services():
    files = dict(LINUX_FILES, **{"/var/run/reboot-required": ""})
    r = linux.Linux().collect(FakeHost(files, {"systemctl --failed --no-legend --plain --no-pager":
                                               "a.service loaded failed failed A\nb.service loaded failed failed B\n"}))
    assert r.metrics["failed_unit_count"] == 2
    assert "restart needed" in r.problems and "2 failed services" in r.problems


def test_linux_survives_missing_and_garbage_files():
    r = linux.Linux().collect(FakeHost({"/proc/meminfo": "garbage", "/proc/uptime": "x", "/proc/loadavg": "",
                                        "/sys/class/thermal/thermal_zone0/temp": "NaN", "/sys/class/thermal/thermal_zone1/temp": "999999999"}))
    keys = by_key(r)
    assert "mem_total" not in keys and "uptime" not in keys and "temp" not in keys


def test_hostile_text_is_cleaned():
    r = linux.Linux().collect(FakeHost({"/etc/os-release": 'PRETTY_NAME="Evil\x1b[31m\x07 ' + "x" * 300 + '"\n'}))
    value = by_key(r)["os"]["value"]
    assert "\x1b" not in value and "\x07" not in value and len(value) <= osinfo.MAX_TEXT


def test_fact_rejects_bad_numbers_and_kinds():
    r = Reading()
    for bad in (float("nan"), float("inf"), "abc", None, 1e30):
        r.fact("k", "L", "bytes", bad)
    r.fact("k", "L", "weird-kind", 1)
    r.fact("k", "L", "text", "   ")
    assert r.facts == []
    r.fact("k", "L", "bytes", 5)
    assert r.facts[0]["value"] == 5.0


def test_macos_parsers_on_recorded_output():
    assert macos.parse_boottime("{ sec = 1700000000, usec = 123 } Tue Nov 14 2023", now=1700003600) == 3600
    assert macos.parse_boottime("nonsense") is None
    assert macos.parse_boottime("{ sec = 1700000000 }", now=1600000000) is None
    vm = ("Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:    1000.\n"
          "Pages inactive:    500.\nPages speculative:   100.\n")
    assert macos.parse_vm_stat(vm) == (1600 * 16384, 16384)
    assert macos.parse_vm_stat("no page size") is None
    batt = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t83%; discharging; 4:10 remaining"
    assert macos.parse_pmset_batt(batt) == (83, False)
    assert macos.parse_pmset_batt("Now drawing from 'AC Power'\n 100%; charged") == (100, True)
    assert macos.parse_pmset_batt("") == (None, None)


def test_macos_plugin_end_to_end_with_canned_commands():
    host = FakeHost(commands={"sysctl -n kern.boottime": "{ sec = %d, usec = 0 }" % (int(time.time()) - 7200),
                              "sysctl -n hw.memsize": str(16 * 1024**3),
                              "vm_stat": "Mach Virtual Memory Statistics: (page size of 4096 bytes)\nPages free: 524288.\nPages inactive: 524288.\n",
                              "pmset -g batt": "Now drawing from 'AC Power'\n -InternalBattery-0\t55%; charging"})
    r = macos.MacOS().collect(host)
    assert 7100 < r.metrics["uptime_s"] < 7400 and r.metrics["mem_pct"] == 75.0 and r.metrics["battery_charge_pct"] == 55


def test_bsd_plugin_with_canned_sysctl():
    host = FakeHost(commands={"sysctl -n kern.boottime": "{ sec = %d, usec = 0 }" % (int(time.time()) - 600),
                              "sysctl -n hw.physmem": str(8 * 1024**3), "sysctl -n hw.pagesize": "4096",
                              "sysctl -n vm.stats.vm.v_free_count": str(1024**3 // 4096 * 2)})
    r = bsd.BSD().collect(host)
    assert 500 < r.metrics["uptime_s"] < 800 and r.metrics["mem_pct"] == 75.0
    assert bsd.parse_int("12345\n") == 12345 and bsd.parse_int("x") is None


def test_plugin_selection():
    expect = {"linux": "linux", "linux2": "linux", "win32": "windows", "cygwin": "windows", "darwin": "macos",
              "freebsd14": "bsd", "openbsd7": "bsd", "netbsd": "bsd", "dragonfly6": "bsd", "sunos5": "portable", "aix7": "portable"}
    for name, plugin in expect.items():
        assert osinfo.select(name).name == plugin, name
    assert {p.name for p in osinfo.all_plugins()} == {"linux", "windows", "macos", "bsd", "portable"}


@pytest.mark.parametrize("plugin", ["linux", "windows", "macos", "bsd", "portable"])
def test_every_plugin_survives_an_empty_host(plugin):
    """No plugin may raise when the OS gives it nothing (or when it runs on the wrong OS)."""
    p = next(x for x in osinfo.all_plugins() if x.name == plugin)
    r = p.collect(FakeHost(disk=None))
    assert isinstance(r, Reading)
    for f in r.facts:
        assert f["kind"] in osinfo.FACT_KINDS


def test_this_machine_really_works():
    """Runs the real plugin for whichever OS the tests are on."""
    r = osinfo.select().collect(Host())
    keys = by_key(r)
    assert "os" in keys and "disk_total" in keys and "cpus" in keys
    assert 0 <= r.metrics["disk_root_pct"] <= 100
    if sys.platform in ("win32", "linux"):
        assert keys["mem_total"]["value"] > 10**8 and keys["uptime"]["value"] > 0
        assert 0 < r.metrics["mem_pct"] <= 100
    for f in r.facts:
        if isinstance(f["value"], float):
            assert math.isfinite(f["value"])


def test_plugins_never_use_a_shell_or_dynamic_code():
    for path in PKG.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "shell=True" not in text and "os.system" not in text and "eval(" not in text and "exec(" not in text, path.name
        assert "importlib" not in text and "entry_points" not in text, f"{path.name}: plugins must be built in, not loaded"
    # commands are fixed argument lists passed to Host.run
    for path in PKG.glob("*.py"):
        for m in re.finditer(r"host\.run\((.*?)\)", path.read_text(encoding="utf-8")):
            assert m.group(1).lstrip().startswith("["), (path.name, m.group(1))


def make_adapter(files, disk=(1000, 400), **cfg):
    return adapter.OsInfoAdapter(OsInfoConfig(enabled=True, **cfg), plugin=linux.Linux(), host=FakeHost(files, disk=disk))


def test_adapter_health_thresholds():
    assert make_adapter(LINUX_FILES).poll().status == HealthStatus.HEALTHY
    assert make_adapter(LINUX_FILES, disk=(1000, 880)).poll().status == HealthStatus.DEGRADED
    crit = make_adapter(LINUX_FILES, disk=(1000, 970)).poll()
    assert crit.status == HealthStatus.CRITICAL and "disk 97% full" in crit.summary
    low = dict(LINUX_FILES, **{"/proc/meminfo": "MemTotal: 1000 kB\nMemAvailable: 10 kB\n"})
    assert make_adapter(low).poll().status == HealthStatus.DEGRADED
    assert make_adapter(dict(LINUX_FILES, **{"/run/reboot-required": ""})).poll().status == HealthStatus.DEGRADED
    empty = adapter.OsInfoAdapter(OsInfoConfig(enabled=True), plugin=linux.Linux(), host=FakeHost(disk=None)).poll()
    assert empty.status in (HealthStatus.UNKNOWN, HealthStatus.HEALTHY)


def test_adapter_unknown_when_plugin_gives_nothing():
    class Nothing(osinfo.Plugin):
        name = "nothing"

        def collect(self, host):
            return Reading()
    h = adapter.OsInfoAdapter(OsInfoConfig(enabled=True), plugin=Nothing(), host=FakeHost()).poll()
    assert h.status == HealthStatus.UNKNOWN and "nothing" in h.summary


def test_config_defaults_and_validation():
    assert ClawOpsConfig().os_info.enabled is False
    with pytest.raises(ValueError):
        OsInfoConfig(name="../x")
    with pytest.raises(ValueError):
        OsInfoConfig(disk_warn_pct=500)


def test_collector_stores_facts_and_fleetview_shows_them(tmp_path, monkeypatch):
    config = ClawOpsConfig(workstation={"enabled": False}, os_info={"enabled": True, "name": "mybox"}, storage={"data_dir": tmp_path})
    monkeypatch.setattr("clawops.osinfo.adapter.select", lambda *_: linux.Linux())
    monkeypatch.setattr("clawops.osinfo.adapter.Host", lambda: FakeHost(LINUX_FILES))
    store = StateStore(tmp_path)
    CollectorEngine(config, store).poll_once(enable_llm_triage=False)
    view = fleetview.read(config, store)
    node = next(n for n in view.nodes if n.id == "mybox")
    assert node.source == "os_info" and node.health == "healthy"
    assert {f["key"] for f in node.facts} >= {"os", "uptime", "mem_total", "disk_total"}
    assert node.metrics["mem_pct"] == 50.0


def test_fleetview_rechecks_stored_facts(tmp_path):
    config = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    bad = [{"kind": "text", "key": "a", "label": "A\x1b[31m 192.168.4.4", "value": "x\x07y"},   # privacy-ok
           {"kind": "bytes", "key": "b", "label": "B", "value": float("nan")},
           {"kind": "bytes", "key": "c", "label": "C", "value": -5},
           {"kind": "evil", "key": "d", "label": "D", "value": 1},
           {"kind": "flag", "key": "e", "label": "E", "value": "yes"},
           {"kind": "temp", "key": "f", "label": "F", "value": -20},
           "not a dict", {"kind": "count", "key": "g", "label": "G", "value": True}]
    out = fleetview.clean_facts(config, bad)
    assert [f["key"] for f in out] == ["a", "f"]
    assert "\x1b" not in str(out) and "192.168.4.4" not in str(out) and "\x07" not in str(out)   # privacy-ok
    assert fleetview.clean_facts(config, "nope") == [] and len(fleetview.clean_facts(config, [bad[5]] * 100)) == 24


def test_demo_shows_system_details():
    import shutil

    from fastapi.testclient import TestClient

    from clawops.demo.gui_feed import DemoFeed
    from clawops.gui import create_app
    config, store, feed, directory = DemoFeed.create()
    try:
        app = create_app(config, store, demo=feed, poll=False, token="t" * 32)
        with TestClient(app, base_url="http://127.0.0.1:8765") as c:
            d = c.get("/api/overview", headers={"X-ClawOps-Token": "t" * 32}).json()
        with_facts = [n for n in d["nodes"] if n["facts"]]
        assert len(with_facts) == 1 and {f["kind"] for f in with_facts[0]["facts"]} >= {"bytes", "duration", "temp"}
    finally:
        shutil.rmtree(directory, ignore_errors=True)


# ---- fixes from the second blind audit ----

def test_os_info_and_workstation_report_once(tmp_path):
    config = ClawOpsConfig(workstation={"enabled": True}, os_info={"enabled": True}, storage={"data_dir": tmp_path})
    full = adapter.OsInfoAdapter(config.os_info, plugin=linux.Linux(), host=FakeHost(LINUX_FILES, disk=(1000, 990)),
                                 informational=True).poll()
    assert full.status == HealthStatus.HEALTHY            # the workstation check owns the alarm
    loud = adapter.OsInfoAdapter(config.os_info, plugin=linux.Linux(), host=FakeHost(LINUX_FILES, disk=(1000, 990))).poll()
    assert loud.status == HealthStatus.CRITICAL


def test_os_info_name_cannot_collide_with_another_target():
    with pytest.raises(ValueError):
        ClawOpsConfig(workstation={"enabled": True, "name": "box"}, os_info={"enabled": True, "name": "box"})
    with pytest.raises(ValueError):
        ClawOpsConfig(generic_targets=[{"name": "nas", "address": "192.0.2.5", "probes": [{"kind": "tcp", "port": 22}]}],
                      workstation={"enabled": False}, os_info={"enabled": True, "name": "nas"})
    ClawOpsConfig(workstation={"enabled": True}, os_info={"enabled": True, "name": "this-host"})


def test_threshold_order_is_checked():
    with pytest.raises(ValueError):
        OsInfoConfig(disk_warn_pct=99, disk_crit_pct=50)


def test_freebsd_memory_counts_reclaimable_pages_as_free():
    host = FakeHost(commands={"sysctl -n hw.physmem": str(8 * 1024**3), "sysctl -n hw.pagesize": "4096",
                              "sysctl -n vm.stats.vm.v_free_count": "100000",
                              "sysctl -n vm.stats.vm.v_inactive_count": str(1024**3 * 5 // 4096),
                              "sysctl -n vm.stats.vm.v_laundry_count": "0"})
    r = bsd.BSD().collect(host)
    assert r.metrics["mem_pct"] < 40


def test_netbsd_uses_64_bit_memory_and_ignores_negative():
    host = FakeHost(commands={"sysctl -n hw.physmem64": str(16 * 1024**3), "sysctl -n hw.physmem": "-2147483648"})
    assert by_key(bsd.BSD().collect(host))["mem_total"]["value"] == 16 * 1024**3
    bad = bsd.BSD().collect(FakeHost(commands={"sysctl -n hw.physmem": "-5"}))
    assert "mem_total" not in by_key(bad)


def test_boottime_ignores_usec():
    assert macos.parse_boottime("{ usec = 5, sec = 1700000000 }", now=1700000100) == 100


def test_host_run_uses_system_folders_and_a_time_budget(monkeypatch):
    h = Host()
    h.BUDGET_S = 0.0
    assert h.run(["sysctl", "-n", "x"]) is None            # budget spent: nothing runs
    h = Host()
    if h.__class__.__mro__ and __import__("os").name != "nt":
        assert h._find("sh") in ("/bin/sh", "/usr/bin/sh")


def test_windows_name_matches_build():
    from clawops.osinfo import windows
    r = windows.Windows().collect(FakeHost())
    name = by_key(r)["os"]["value"]
    if sys.platform == "win32":
        assert name.startswith("Windows ") and "-" not in name
