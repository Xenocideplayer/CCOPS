"""Lightweight remote Linux/VPS maintenance daemon (clawops-node) bound to Headscale tailscale0.

By design, this daemon exposes ZERO arbitrary shell execution endpoint. Every remote action
requires Bearer token auth (fail-closed), disables unauthenticated docs/OpenAPI, logs an audit
record, and validates inputs against target-local allowlists.
"""

from __future__ import annotations

import hmac
import ipaddress
import logging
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

logger = logging.getLogger("clawops.node_agent")

_UNIT_NAME_RE = re.compile(r"^[a-zA-Z0-9._@-]{1,64}$")
# Strict version token: cannot start with '-' or contain '..' or '@' (Audit #4 N3)
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")


class RestartRequest(BaseModel):
    service: str


class UpgradeRequest(BaseModel):
    target: str
    to_version: str


@dataclass
class NodeAgentPolicy:
    """Target-local allowlist enforced independently on the remote VPS/host."""

    node_name: str = "vps-node"
    allowlisted_services: set[str] = field(default_factory=lambda: {"nginx", "caddy"})
    allowlisted_upgrades: set[str] = field(default_factory=lambda: {"canary-app"})
    bearer_token: str | None = None


def is_safe_bind_address(host: str) -> bool:
    """Allow loopback (127.0.0.1 / ::1) or Headscale/Tailscale CGNAT (100.64.0.0/10) only."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    tailnet = ipaddress.ip_network("100.64.0.0/10")
    return isinstance(addr, ipaddress.IPv4Address) and addr in tailnet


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
) -> FastAPI:
    """Build the strictly typed clawops-node FastAPI application (fail-closed auth, zero /exec)."""
    cfg = policy or NodeAgentPolicy()
    # Audit #4 N1: fail closed if no Bearer token is configured
    if not (cfg.bearer_token and cfg.bearer_token.strip()):
        raise ValueError("NodeAgentPolicy.bearer_token is required (auth cannot fail open)")

    expected_bytes = f"Bearer {cfg.bearer_token.strip()}".encode("utf-8")
    diag_cb = diagnose_fn or _default_diagnose
    restart_cb = restart_fn or _default_restart

    # Audit #4 N4: disable unauthenticated OpenAPI/Swagger/ReDoc endpoints
    app = FastAPI(
        title="ClawOps Node Agent (Zero-Exec Typed Maintenance API)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    def _check_auth(authorization: str | None) -> None:
        if not authorization:
            raise HTTPException(status_code=401, detail="unauthorized")
        # Audit #4 N2: compare bytes so non-ASCII headers return 401 instead of TypeError 500
        try:
            got_bytes = authorization.encode("utf-8")
        except UnicodeEncodeError:
            raise HTTPException(status_code=401, detail="unauthorized")
        if not hmac.compare_digest(got_bytes, expected_bytes):
            raise HTTPException(status_code=401, detail="unauthorized")

    def _validate_unit(name: str, allowlist: set[str]) -> str:
        clean = name.strip().removesuffix(".service")
        if not _UNIT_NAME_RE.match(clean) or clean.startswith("-") or ".." in clean:
            raise HTTPException(status_code=400, detail="invalid service/target name")
        if clean not in allowlist:
            raise HTTPException(
                status_code=403,
                detail=f"'{clean}' is not in this node's local allowlist",
            )
        return clean

    def _validate_version(version: str) -> str:
        clean = version.strip()
        if not _VERSION_RE.match(clean) or ".." in clean:
            raise HTTPException(status_code=400, detail="invalid version format")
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
            "allowlisted_services": sorted(cfg.allowlisted_services),
            "allowlisted_upgrades": sorted(cfg.allowlisted_upgrades),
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
        logger.info("node=%s action=restart service=%s status=started", cfg.node_name, clean_svc)
        ok, detail = restart_cb(clean_svc)
        logger.info(
            "node=%s action=restart service=%s ok=%s detail=%s",
            cfg.node_name,
            clean_svc,
            ok,
            redact_text(detail)[0],
        )
        if not ok:
            raise HTTPException(status_code=500, detail=f"restart failed: {detail}")
        return {"node": cfg.node_name, "service": clean_svc, "restarted": True, "detail": detail}

    @app.post("/v1/maintenance/upgrade")
    def maintenance_upgrade(
        req: UpgradeRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(authorization)
        clean_target = _validate_unit(req.target, cfg.allowlisted_upgrades)
        clean_ver = _validate_version(req.to_version)
        logger.info(
            "node=%s action=upgrade target=%s to_version=%s status=started",
            cfg.node_name,
            clean_target,
            clean_ver,
        )
        if upgrade_fn is not None:
            res = upgrade_fn(clean_target, clean_ver)
            logger.info(
                "node=%s action=upgrade target=%s to_version=%s result=%s",
                cfg.node_name,
                clean_target,
                clean_ver,
                res.get("committed"),
            )
            return res
        return {
            "node": cfg.node_name,
            "target": clean_target,
            "to_version": clean_ver,
            "committed": False,
            "rolled_back": False,
            "reason": "no host upgrade runner configured on this node",
        }

    return app


def main() -> None:
    bind_host = os.environ.get("CLAWOPS_NODE_BIND", "127.0.0.1")
    port = int(os.environ.get("CLAWOPS_NODE_PORT", "18445"))
    allow_insecure = os.environ.get("CLAWOPS_NODE_ALLOW_ANY_BIND", "0") == "1"
    token = os.environ.get("CLAWOPS_NODE_TOKEN", "").strip()

    if not token:
        raise SystemExit(
            "Refusing to start clawops-node without CLAWOPS_NODE_TOKEN (auth cannot fail open)."
        )

    if not allow_insecure and not is_safe_bind_address(bind_host):
        raise SystemExit(
            f"Refusing to bind clawops-node on '{bind_host}': must be loopback or "
            "Headscale/Tailscale 100.64.0.0/10 (tailscale0). Set CLAWOPS_NODE_ALLOW_ANY_BIND=1 to override."
        )

    services = {
        s.strip()
        for s in os.environ.get("CLAWOPS_NODE_SERVICES", "nginx,caddy").split(",")
        if s.strip()
    }
    upgrades = {
        u.strip()
        for u in os.environ.get("CLAWOPS_NODE_UPGRADES", "canary-app").split(",")
        if u.strip()
    }
    policy = NodeAgentPolicy(
        node_name=os.environ.get("CLAWOPS_NODE_NAME", "vps-node"),
        allowlisted_services=services,
        allowlisted_upgrades=upgrades,
        bearer_token=token,
    )
    uvicorn.run(create_node_agent_app(policy), host=bind_host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
