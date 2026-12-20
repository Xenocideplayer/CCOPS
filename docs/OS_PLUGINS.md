# OS plugins: extra facts about the monitoring machine

```yaml
os_info:
  enabled: true
  name: this-host
```

Turn this on and the machine ClawOps runs on appears as a node (source `os_info`) with a **System details** card: operating system, kernel or build, uptime, memory installed and in use, main disk, CPU cores, temperature, battery, whether a restart is needed, and failed services where the OS can tell. Values are typed, so each person reads them in their own units (Settings, Units and time).

## What each plugin reads

| OS | Plugin | Reads |
| --- | --- | --- |
| Linux | `linux` | `/proc`, `/sys`, `/etc/os-release`, the reboot-required flag, `systemctl --failed` |
| Windows | `windows` | Win32 calls through `ctypes`: memory, uptime, battery and power source; the registry for restart pending |
| macOS | `macos` | `sysctl`, `vm_stat`, `pmset` |
| FreeBSD, OpenBSD, NetBSD, DragonFly | `bsd` | `sysctl`, `uname` |
| Anything else | `portable` | What Python itself can say: OS name, load, disk, CPU count |

The right one is chosen from the OS. Health: `degraded` when a restart is needed, a service has failed, memory is over `mem_warn_pct` or the disk is over `disk_warn_pct`; `critical` over `disk_crit_pct`; `unknown` if the plugin returns nothing.

## Limits, on purpose

- **It reports on the machine ClawOps runs on only.** To watch another Windows, macOS or BSD machine, run `clawops-probe` there (see [PROBE.md](PROBE.md)), which uses these same plugins. For another Linux server use `clawops-node`; for any other device use `generic_targets` or a BMC.
- **Read-only, no privileges, standard library only.** Fixed argument lists, no shell, short timeouts, nothing raises, and every string is cleaned and length-limited. The dashboard re-checks stored facts before showing them.
- **Plugins are built in.** ClawOps does not load code from a folder or the network, because that would let a file on disk run as the monitoring user. To add an OS or a fact, add a module under `clawops/osinfo/` with a `Plugin` subclass and open a PR.
- On Linux, `workstation` already checks CPU, disk, SMART and the journal in more depth. `os_info` adds the typed facts and works the same way on other systems. If both are enabled, `os_info` only supplies facts and never raises a second alarm, so one problem is reported once. `os_info.name` must differ from every other target name, including `remote_nodes`; the config refuses a duplicate.

## Tested how

Linux and Windows plugins run for real in the tests on those systems. The Linux, macOS and BSD parsers are tested against recorded sample output. **The macOS and BSD plugins have not run on real macOS or BSD machines yet.**
