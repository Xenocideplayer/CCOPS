"""Lightweight remote Linux/VPS maintenance daemon (clawops-node) bound to Headscale tailscale0.

By design, this daemon exposes ZERO arbitrary shell execution endpoint. Every remote action
is strictly typed, uses list argv (shell=False), and is validated against the target host's
own local allowlist with automatic rollback on verification failure.
"""

from __future__ import annotations

import hmac
import ipaddress
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable

import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from clawops.scrubber import redact_text

_UNIT_NAME_RE = re.compile(r"^[a-zA-Z0-9._@-]{1,64}$")
_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,63}$")


class RestartRequest(BaseModel):
    service: str


class UpgradeRequest(BaseModel):
    target: str
    to_version: str = "latest"


class InstallRequest(BaseModel):
    package: str
    dry_run: bool = False


@dataclass
class NodeAgentPolicy:
    """Target-local allowlist enforced independently on the remote VPS/host."""

    node_name: str = "vps-node"
    allowlisted_services: set[str] = field(default_factory=lambda: {"nginx", "caddy"})
    allowlisted_upgrades: set[str] = field(default_factory=lambda: {"canary-app"})
    allowlisted_packages: set[str] = field(default_factory=lambda: {"htop", "jq", "btop", "ripgrep"})
    bearer_token: str | None = None
    dry_run_default: bool = False


def is_safe_bind_address(host: str) -> bool:
    """Allow loopback (127.0.0.1 / ::1), RFC1918 LAN (explicit opt-in), or Headscale CGNAT."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    tailnet = ipaddress.ip_network("100.64.0.0/10")
    return isinstance(addr, ipaddress.IPv4Address) and addr in tailnet


def is_lan_or_tailnet_bind_address(host: str) -> bool:
    """Allow loopback, Headscale 100.64.0.0/10, or RFC1918 LAN IP (never 0.0.0.0 or public IP)."""
    if is_safe_bind_address(host):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_private and not addr.is_unspecified and not addr.is_link_local


def detect_package_manager(which_fn: Callable[[str], str | None] = shutil.which) -> str | None:
    """Detect native Linux package manager (dnf, apt-get, or apk)."""
    for mgr in ("dnf", "apt-get", "apk"):
        if which_fn(mgr):
            return mgr
    return None


class PackageInstallerRunner:
    """Safe, non-shell (shell=False) package installer with snapshot state & automatic rollback."""

    def __init__(
        self,
        *,
        pkg_manager: str | None = None,
        run_fn: Callable[[list[str]], tuple[int, str]] | None = None,
    ) -> None:
        self.pkg_manager = pkg_manager or detect_package_manager()
        self._run = run_fn or self._default_run

    @staticmethod
    def _default_run(cmd: list[str]) -> tuple[int, str]:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
            out = (proc.stdout + "\n" + proc.stderr).strip()
            return proc.returncode, out
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            return 127, str(exc)

    def query_installed_version(self, package: str) -> str | None:
        """Return installed package version string or None if absent."""
        if self.pkg_manager == "dnf":
            rc, out = self._run(["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", package])
            return out.strip() if rc == 0 and out.strip() else None
        if self.pkg_manager == "apt-get":
            rc, out = self._run(["dpkg-query", "-W", "-f=${Status}|${Version}", package])
            if rc == 0 and out.startswith("install ok installed|"):
                return out.split("|", 1)[1].strip()
            return None
        if self.pkg_manager == "apk":
            rc, out = self._run(["apk", "info", "-e", package])
            return out.strip() if rc == 0 and out.strip() else None
        return None

    def _install_cmd(self, package: str) -> list[str]:
        if self.pkg_manager == "dnf":
            return ["dnf", "install", "-y", package]
        if self.pkg_manager == "apt-get":
            return ["apt-get", "install", "-y", package]
        if self.pkg_manager == "apk":
            return ["apk", "add", "--no-cache", package]
        raise RuntimeError("No supported package manager (dnf, apt-get, apk) detected")

    def _rollback_cmd(self, package: str, previous_version: str | None) -> list[str]:
        if previous_version is None:
            if self.pkg_manager == "dnf":
                return ["dnf", "remove", "-y", package]
            if self.pkg_manager == "apt-get":
                return ["apt-get", "remove", "-y", package]
            if self.pkg_manager == "apk":
                return ["apk", "del", package]
        else:
            if self.pkg_manager == "dnf":
                return ["dnf", "downgrade", "-y", f"{package}-{previous_version}"]
            if self.pkg_manager == "apt-get":
                return ["apt-get", "install", "-y", "--allow-downgrades", f"{package}={previous_version}"]
            if self.pkg_manager == "apk":
                return ["apk", "add", "--no-cache", f"{package}={previous_version}"]
        raise RuntimeError("No supported package manager detected for rollback")

    def install_or_upgrade(
        self,
        package: str,
        *,
        dry_run: bool = False,
        verify_fn: Callable[[str], bool] | None = None,
    ) -> dict[str, Any]:
        """Run PREFLIGHT -> RECORD_STATE -> APPLY -> VERIFY -> COMMIT or AUTO-ROLLBACK."""
        timeline: list[str] = ["PREFLIGHT"]
        if not self.pkg_manager:
            return {
                "package": package,
                "committed": False,
                "rolled_back": False,
                "reason": "no supported package manager detected",
                "timeline": timeline,
            }

        timeline.append("RECORD_STATE")
        prev_ver = self.query_installed_version(package)

        if dry_run:
            return {
                "package": package,
                "pkg_manager": self.pkg_manager,
                "previous_version": prev_ver,
                "installed_version": prev_ver,
                "committed": False,
                "rolled_back": False,
                "dry_run": True,
                "reason": f"dry-run: would run {' '.join(self._install_cmd(package))}",
                "timeline": timeline + ["DRY_RUN"],
            }

        timeline.append("APPLY")
        rc, apply_out = self._run(self._install_cmd(package))
        if rc != 0:
            timeline.append("ROLLBACK")
            rb_rc, _ = self._run(self._rollback_cmd(package, prev_ver))
            return {
                "package": package,
                "pkg_manager": self.pkg_manager,
                "previous_version": prev_ver,
                "installed_version": self.query_installed_version(package),
                "committed": False,
                "rolled_back": rb_rc == 0,
                "reason": f"install exited {rc}: {redact_text(apply_out[:200])[0]}",
                "timeline": timeline,
            }

        timeline.append("VERIFY")
        new_ver = self.query_installed_version(package)
        verified = new_ver is not None and (verify_fn(package) if verify_fn else True)
        if verified:
            timeline.append("COMMIT")
            return {
                "package": package,
                "pkg_manager": self.pkg_manager,
                "previous_version": prev_ver,
                "installed_version": new_ver,
                "committed": True,
                "rolled_back": False,
                "reason": f"verified {package} ({new_ver}) via {self.pkg_manager}",
                "timeline": timeline,
            }

        timeline.append("ROLLBACK")
        rb_rc, rb_out = self._run(self._rollback_cmd(package, prev_ver))
        return {
            "package": package,
            "pkg_manager": self.pkg_manager,
            "previous_version": prev_ver,
            "installed_version": self.query_installed_version(package),
            "committed": False,
            "rolled_back": rb_rc == 0,
            "reason": (
                f"post-install verify failed for {package}; rollback exit={rb_rc} "
                f"({redact_text(rb_out[:160])[0]})"
            ),
            "timeline": timeline,
        }


def _default_diagnose(unit: str) -> list[str]:
    lines: list[str] = []
    for cmd in (
        ["systemctl", "status", unit, "--no-pager", "-n", "10"],
        ["journalctl", "-u", unit, "-n", "20", "--no-pager", "-o", "short-iso"],
    ):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            lines.extend(proc.stdout.splitlines()[:25])
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            pass
    return lines


def _default_restart(service: str) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["systemctl", "restart", service],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0:
            return True, f"restarted {service}"
        return False, (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return False, str(exc)


def create_node_agent_app(
    policy: NodeAgentPolicy | None = None,
    *,
    diagnose_fn: Callable[[str], list[str]] | None = None,
    restart_fn: Callable[[str], tuple[bool, str]] | None = None,
    upgrade_fn: Callable[[str, str], dict[str, Any]] | None = None,
    package_runner: PackageInstallerRunner | None = None,
) -> FastAPI:
    """Build the strictly typed clawops-node FastAPI application (zero /exec endpoints)."""
    cfg = policy or NodeAgentPolicy()
    diag_cb = diagnose_fn or _default_diagnose
    restart_cb = restart_fn or _default_restart
    pkg_runner = package_runner or PackageInstallerRunner()

    app = FastAPI(title="ClawOps Node Agent (Zero-Exec Typed Maintenance API)")

    def _check_auth(authorization: str | None) -> None:
        if not cfg.bearer_token:
            return
        expected = f"Bearer {cfg.bearer_token}"
        if not authorization or not hmac.compare_digest(authorization, expected):
            raise HTTPException(status_code=401, detail="unauthorized")

    def _validate_unit(name: str, allowlist: set[str]) -> str:
        clean = name.strip().removesuffix(".service")
        if not _UNIT_NAME_RE.match(clean):
            raise HTTPException(status_code=400, detail="invalid service/target name")
        if clean not in allowlist:
            raise HTTPException(
                status_code=403,
                detail=f"'{clean}' is not in this node's local allowlist",
            )
        return clean

    def _validate_package(name: str) -> str:
        clean = name.strip()
        if not _PKG_NAME_RE.match(clean):
            raise HTTPException(status_code=400, detail="invalid package name")
        if clean not in cfg.allowlisted_packages:
            raise HTTPException(
                status_code=403,
                detail=f"package '{clean}' is not in this node's local allowlisted_packages",
            )
        return clean

    @app.get("/v1/health")
    def health(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _check_auth(authorization)
        usage = shutil.disk_usage("/")
        disk_pct = round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0
        status = "degraded" if disk_pct >= 90.0 else "ok"
        return {
            "node": cfg.node_name,
            "status": status,
            "disk_root_pct": disk_pct,
            "pkg_manager": pkg_runner.pkg_manager,
            "allowlisted_services": sorted(cfg.allowlisted_services),
            "allowlisted_upgrades": sorted(cfg.allowlisted_upgrades),
            "allowlisted_packages": sorted(cfg.allowlisted_packages),
        }

    @app.get("/v1/diagnose")
    def diagnose(
        unit: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(authorization)
        clean_unit = _validate_unit(unit, cfg.allowlisted_services)
        raw_lines = diag_cb(clean_unit)
        redacted_lines = [redact_text(line)[0] for line in raw_lines[:40]]
        return {
            "node": cfg.node_name,
            "unit": clean_unit,
            "lines": redacted_lines,
        }

    @app.post("/v1/maintenance/restart")
    def maintenance_restart(
        req: RestartRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(authorization)
        clean_svc = _validate_unit(req.service, cfg.allowlisted_services)
        ok, detail = restart_cb(clean_svc)
        if not ok:
            raise HTTPException(status_code=500, detail=f"restart failed: {detail}")
        return {"node": cfg.node_name, "service": clean_svc, "restarted": True, "detail": detail}

    @app.post("/v1/maintenance/install")
    def maintenance_install(
        req: InstallRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(authorization)
        clean_pkg = _validate_package(req.package)
        result = pkg_runner.install_or_upgrade(
            clean_pkg,
            dry_run=req.dry_run or cfg.dry_run_default,
        )
        return {"node": cfg.node_name, **result}

    @app.post("/v1/maintenance/upgrade")
    def maintenance_upgrade(
        req: UpgradeRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(authorization)
        clean_target = _validate_unit(req.target, cfg.allowlisted_upgrades)
        if not _UNIT_NAME_RE.match(req.to_version.strip()):
            raise HTTPException(status_code=400, detail="invalid version format")
        if upgrade_fn is not None:
            return upgrade_fn(clean_target, req.to_version.strip())
        if clean_target in cfg.allowlisted_packages:
            result = pkg_runner.install_or_upgrade(clean_target, dry_run=cfg.dry_run_default)
            return {"node": cfg.node_name, **result}
        return {
            "node": cfg.node_name,
            "target": clean_target,
            "to_version": req.to_version.strip(),
            "committed": False,
            "rolled_back": False,
            "reason": "no host upgrade runner configured on this node",
        }

    return app


def main() -> None:
    bind_host = os.environ.get("CLAWOPS_NODE_BIND", "127.0.0.1")
    port = int(os.environ.get("CLAWOPS_NODE_PORT", "18445"))
    allow_lan = os.environ.get("CLAWOPS_NODE_ALLOW_LAN_BIND", "0") == "1"
    allow_insecure = os.environ.get("CLAWOPS_NODE_ALLOW_ANY_BIND", "0") == "1"

    bind_ok = (
        allow_insecure
        or (allow_lan and is_lan_or_tailnet_bind_address(bind_host))
        or is_safe_bind_address(bind_host)
    )
    if not bind_ok:
        raise SystemExit(
            f"Refusing to bind clawops-node on '{bind_host}': must be loopback or "
            "Headscale/Tailscale 100.64.0.0/10 (or set CLAWOPS_NODE_ALLOW_LAN_BIND=1 for private LAN)."
        )

    services = {
        s.strip()
        for s in os.environ.get("CLAWOPS_NODE_SERVICES", "nginx,caddy").split(",")
        if s.strip()
    }
    upgrades = {
        u.strip()
        for u in os.environ.get("CLAWOPS_NODE_UPGRADES", "canary-app,htop,jq").split(",")
        if u.strip()
    }
    packages = {
        p.strip()
        for p in os.environ.get("CLAWOPS_NODE_PACKAGES", "htop,jq,btop,ripgrep").split(",")
        if p.strip()
    }
    policy = NodeAgentPolicy(
        node_name=os.environ.get("CLAWOPS_NODE_NAME", "staging-node"),
        allowlisted_services=services,
        allowlisted_upgrades=upgrades,
        allowlisted_packages=packages,
        bearer_token=os.environ.get("CLAWOPS_NODE_TOKEN") or None,
        dry_run_default=os.environ.get("CLAWOPS_NODE_DRY_RUN", "0") == "1",
    )
    uvicorn.run(create_node_agent_app(policy), host=bind_host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
