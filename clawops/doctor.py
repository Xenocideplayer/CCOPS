"""`clawops doctor`: one report on whether this install is ready to monitor real devices.

Read-only. It never prints a secret (only whether each named environment variable is set), never logs in
to a device, and connects only to the addresses already in your config. Network checks are plain TCP connects.

Levels: ok, info, warn (works, but something optional is missing), fail (monitoring will not work).
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlsplit

from clawops.config import ClawOpsConfig
from clawops.safe_which import which as safe_which

LEVELS = ("ok", "info", "warn", "fail")


@dataclass(frozen=True)
class Check:
    name: str
    level: str
    detail: str
    fix: str = ""

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


def _endpoint(url: str, default_port: int = 443) -> tuple[str, int] | None:
    try:
        parts = urlsplit(url if "//" in url else f"//{url}")
        if not parts.hostname:
            return None
        scheme_port = {"http": 80, "https": 443}.get(parts.scheme)
        return parts.hostname, parts.port or scheme_port or default_port
    except ValueError:
        return None


def _tcp(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _credential_envs(config: ClawOpsConfig) -> list[tuple[str, str, list[str]]]:
    """(target, kind, env var NAMES) for every target that needs credentials."""
    out: list[tuple[str, str, list[str]]] = []
    for t in config.proxmox_targets:
        out.append((t.name, "Proxmox", [t.token_id_env, t.token_secret_env]))
    for t in config.idrac_targets:
        out.append((t.name, f"BMC ({t.transport})", [t.username_env, t.password_env]))
    if config.unifi:
        out.append((config.unifi.name, "UniFi", [config.unifi.api_key_env]))
    if config.headscale:
        out.append((config.headscale.name, "Headscale", [config.headscale.api_key_env]))
    for t in config.remote_nodes:
        out.append((t.name, "Remote node", [t.token_env]))
    return out


def _endpoints(config: ClawOpsConfig) -> list[tuple[str, str, int]]:
    """(target, host, port) pairs to test with a TCP connect."""
    found: list[tuple[str, str, int]] = []

    def add(name: str, url: str, port: int = 443) -> None:
        ep = _endpoint(url, port)
        if ep:
            found.append((name, *ep))
    for t in config.proxmox_targets:
        add(t.name, t.url, 8006)
    for t in config.idrac_targets:
        if t.transport == "redfish":
            add(t.name, t.url)
        elif t.ipmitool_host:
            found.append((t.name, t.ipmitool_host, 623))          # reported as UDP-only; see _check_reach
    if config.unifi:
        add(config.unifi.name, config.unifi.url)
    if config.headscale:
        add(config.headscale.name, config.headscale.url)
    for t in config.remote_nodes:
        add(t.name, t.url, 18445)
    for g in config.generic_targets:
        for p in g.probes:
            if p.kind == "tcp" and p.port:
                found.append((g.name, g.host, p.port))
            elif p.kind == "http" and p.url:
                add(g.name, p.url, 80)
    return found


def _check_reach(config: ClawOpsConfig, timeout: float) -> list[Check]:
    # IPMI is UDP: a TCP connect to 623 is meaningless, so it is left out here.
    eps = [e for e in dict.fromkeys(_endpoints(config)) if e[2] != 623]
    if not eps:
        return []
    with ThreadPoolExecutor(max_workers=min(16, len(eps))) as pool:
        results = list(pool.map(lambda e: _tcp(e[1], e[2], timeout), eps))
    bad = sorted({f"{n} ({h}:{p})" for (n, h, p), ok in zip(eps, results) if not ok})
    good = len(eps) - len(bad)
    if not bad:
        return [Check("reachability", "ok", f"all {good} endpoints answer from this machine")]
    return [Check("reachability", "warn", f"{good} answer, {len(bad)} do not: " + ", ".join(bad[:6]) + (" ..." if len(bad) > 6 else ""),
                  "Check the address, the device's power and any firewall between this machine and it.")]


class _NoStoreYet(Exception):
    pass


def run_checks(config: ClawOpsConfig, *, config_source: str, policy: Path, reach: bool = True,
               timeout: float = 1.5, env: dict[str, str] | None = None) -> list[Check]:
    env = os.environ if env is None else env
    checks: list[Check] = [Check("config", "ok", config_source)]

    # store
    try:
        from clawops.store import StateStore
        db_file = Path(config.storage.data_dir).expanduser() / "clawops.db"
        if not db_file.exists():                # doctor never creates folders or databases: that happens on the first poll
            anchor = db_file.parent
            while not anchor.exists() and anchor != anchor.parent:
                anchor = anchor.parent
            if not anchor.is_dir() or not os.access(anchor, os.W_OK):
                raise OSError(f"{db_file.parent} cannot be created")
            checks.append(Check("sqlite_wal_store", "info", f"not created yet ({db_file}); it is made the first time clawops polls"))
            raise _NoStoreYet
        store = StateStore(config.storage.data_dir, config.storage.retention_days)
        checks.append(Check("sqlite_wal_store", "ok", str(store.db_path)))
        try:
            import time as _time
            with store._connect() as conn:       # read-only: doctor never creates tables or writes the log
                has = conn.execute("SELECT 1 FROM sqlite_master WHERE name='approvals'").fetchone()
                waiting = conn.execute("SELECT COUNT(*) FROM approvals WHERE state='pending' AND expires>?",
                                       (_time.time(),)).fetchone()[0] if has else 0
            checks.append(Check("approvals", "info" if not waiting else "warn",
                                f"{waiting} blocked command(s) waiting for a decision" if waiting else "nothing waiting",
                                "Run `clawops approvals list`, or open the GUI Approvals page." if waiting else ""))
        except Exception as exc:  # noqa: BLE001 - doctor must keep going
            checks.append(Check("approvals", "warn", f"queue unavailable: {type(exc).__name__}"))
    except _NoStoreYet:
        pass
    except Exception as exc:  # noqa: BLE001
        checks.append(Check("sqlite_wal_store", "fail", f"{type(exc).__name__}: {exc}",
                            "Make storage.data_dir a folder this user can write to."))

    # what is being monitored
    counts = {
        "Proxmox": len(config.proxmox_targets), "BMC": len(config.idrac_targets),
        "other devices": len(config.generic_targets), "UniFi": 1 if config.unifi else 0,
        "Headscale": 1 if config.headscale else 0, "remote nodes": len(config.remote_nodes),
        "UPS": 1 if config.ups.enabled else 0, "this workstation": 1 if config.workstation.enabled and sys.platform.startswith("linux") else 0,
        "OS info": 1 if config.os_info.enabled else 0,
    }
    if config.workstation.enabled and not sys.platform.startswith("linux"):
        checks.append(Check("workstation", "warn", "the workstation check reads Linux tools and cannot work on this computer",
                            "Turn it off (workstation.enabled: false) and use os_info for this machine's details."))
    shown = ", ".join(f"{n} {k}" for k, n in counts.items() if n) or "nothing"
    if sum(counts.values()) == 0:
        checks.append(Check("targets", "fail", "no devices are configured",
                            "Run `clawops setup` to find devices on your network."))
    else:
        checks.append(Check("targets", "ok", shown))

    # credentials: names only, never values
    missing: list[str] = []
    for name, kind, names in _credential_envs(config):
        unset = [n for n in names if not env.get(n)]
        if unset:
            missing.append(f"{name} ({kind}) needs {', '.join(unset)}")
    if missing:
        checks.append(Check("credentials", "fail", "; ".join(missing[:5]) + (" ..." if len(missing) > 5 else ""),
                            "Set those environment variables in the shell or service that runs clawops. "
                            "Config files hold only their names."))
    elif _credential_envs(config):
        checks.append(Check("credentials", "ok", "every named environment variable is set (values not shown)"))

    # tools
    if any(t.transport == "ipmi" for t in config.idrac_targets):
        path = safe_which("ipmitool")
        checks.append(Check("ipmitool", "ok" if path else "fail", path or "not found",
                            "" if path else "Install ipmitool (apt install ipmitool) for IPMI-only servers."))
    if config.ups.enabled:
        path = safe_which("upsc")
        checks.append(Check("nut_upsc", "ok" if path else "fail", path or "not found",
                            "" if path else "Install NUT client tools (apt install nut-client)."))
    for mod, label in (("fastapi", "gui_support"), ("uvicorn", "gui_support")):
        if importlib.util.find_spec(mod) is None:
            checks.append(Check(label, "warn", f"{mod} is not installed, so `clawops gui` will not start",
                                "Install the project dependencies again (uv sync)."))
            break
    else:
        checks.append(Check("gui_support", "ok", "web dashboard dependencies present"))

    # optional runtime pieces: missing is a warning, not a failure
    podman = safe_which("podman")
    checks.append(Check("podman", "ok" if podman else "warn", podman or "not found",
                        "" if podman else "Optional. Only needed for OpenShell sandboxes."))
    os_bin = safe_which("openshell")
    if os_bin and policy.exists():
        proc = subprocess.run([os_bin, "policy", "lint", str(policy)], capture_output=True, text=True, check=False)
        text = (proc.stdout or proc.stderr).strip().splitlines()
        checks.append(Check("openshell_policy_lint", "ok" if proc.returncode == 0 else "fail", text[0] if text else ""))
    else:
        checks.append(Check("openshell_policy_lint", "warn", f"openshell={os_bin or 'missing'} policy_exists={policy.exists()}",
                            "Optional. Needed only for sandboxed command execution."))
    ollama = safe_which("ollama")
    checks.append(Check("ollama", "ok" if ollama else "warn", ollama or "not found",
                        "" if ollama else "Optional. Without it, triage and the command judge use fixed rules only."))

    if config.discord_webhook_env:
        has = bool(env.get(config.discord_webhook_env))
        checks.append(Check("discord", "ok" if has else "info",
                            "webhook is set" if has else f"{config.discord_webhook_env} is not set, so no Discord alerts",
                            "" if has else "Optional."))

    if reach:
        checks.extend(_check_reach(config, timeout))
    return checks


def summarize(checks: list[Check]) -> str:
    n = {lvl: sum(1 for c in checks if c.level == lvl) for lvl in LEVELS}
    if n["fail"]:
        return f"{n['fail']} problem(s) to fix, {n['warn']} warning(s)."
    return f"Ready. {n['warn']} warning(s)." if n["warn"] else "Ready."
