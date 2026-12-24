"""Lightweight remote Linux/VPS maintenance daemon (clawops-node) bound to Headscale tailscale0.

By design, this daemon exposes ZERO arbitrary shell execution endpoint. Every remote action
is strictly typed, uses list argv (shell=False), requires Bearer token auth (fail-closed),
disables unauthenticated docs/OpenAPI, logs an audit record, and is validated against the
target host's own local allowlist with automatic rollback on verification failure.
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import os
import re
import shutil
import subprocess
import threading
from dataclasses import dataclass, field
from itertools import zip_longest
from typing import Any, Callable

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from clawops.cleanup import (
    ALLOWED_CLEANUP_ACTIONS,
    execute_local_cleanup_action,
    validate_cleanup_actions,
)
from clawops.scrubber import redact_log_lines, redact_text
from clawops.usb_ups import scan_sysfs_usb_ups

logger = logging.getLogger("clawops.node_agent")

_MIN_BEARER_TOKEN_LEN = 16
_MAX_REQUEST_BODY_BYTES = 65536
_BODY_READ_TIMEOUT_S = 5.0
_MAX_CONCURRENT_TOTAL = 32
_MAX_CONCURRENT_PER_CLIENT = 8
_UNIT_NAME_RE = re.compile(r"^[a-zA-Z0-9._@-]{1,64}$")
_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,63}$")
# Strict version token: optional numeric RPM/Debian epoch ('2:1.28.0-1.fc44');
# missing epoch sorts as epoch 0. Cannot start with '-' or contain '..' or '@' (Audit #4 N3).
_VERSION_RE = re.compile(r"^(?:[0-9]{1,6}:)?[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$")


_VERSION_PARTS_RE = re.compile(r"^(?:([0-9]+):)?[vV]?([0-9][A-Za-z0-9.+~_^-]*)$")
_VERSION_TOKEN_RE = re.compile(r"[0-9]+|[A-Za-z]+|[+~_^-]")


def _parse_version(ver: str) -> tuple[int, str, str] | None:
    """Split '[epoch:]upstream[-release]' (missing epoch/release count as 0); None when it is not a version."""
    match = _VERSION_PARTS_RE.match(ver.strip())
    if not match:
        return None
    upstream, dash, release = match.group(2).rpartition("-")
    if not dash:
        upstream, release = release, "0"
    return int(match.group(1) or 0), upstream, release


def _compare_version_part(left: str, right: str) -> int | None:
    """-1, 0 or 1; None when the first difference is not number against number (rc1, ~beta, git hashes...)."""
    pairs = zip_longest(_VERSION_TOKEN_RE.findall(left), _VERSION_TOKEN_RE.findall(right), fillvalue="0")
    for a, b in pairs:
        if a.isdigit() and b.isdigit():
            if int(a) != int(b):
                return -1 if int(a) < int(b) else 1
        elif a != b:
            return None
    return 0


def _is_version_downgrade(installed: str | None, requested: str) -> bool:
    """True when requested is older than installed, or when the order cannot be established (fail closed)."""
    if not installed or requested == "latest" or requested == installed:
        return False
    cur = _parse_version(installed)
    req = _parse_version(requested)
    if cur is None or req is None:
        return True
    if req[0] != cur[0]:
        return req[0] < cur[0]
    order = _compare_version_part(req[1], cur[1])
    if order == 0:
        order = _compare_version_part(req[2], cur[2])
    return order is None or order < 0


class RestartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service: str
    dry_run: bool = False


class UpgradeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target: str
    to_version: str = "latest"
    dry_run: bool = False


class InstallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    package: str
    dry_run: bool = False


class CleanupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actions: list[str] = Field(
        default_factory=lambda: ["journal_vacuum", "pkg_cache", "tmp_prune"],
        min_length=1,
        max_length=16,
    )
    dry_run: bool = True
    max_age_days: int = Field(default=7, ge=1, le=90)


@dataclass
class NodeAgentPolicy:
    """Target-local allowlist enforced independently on the remote VPS/host."""

    node_name: str = "vps-node"
    allowlisted_services: set[str] = field(default_factory=lambda: {"nginx", "caddy"})
    allowlisted_upgrades: set[str] = field(default_factory=lambda: {"canary-app"})
    allowlisted_packages: set[str] = field(default_factory=lambda: {"htop", "jq", "btop", "ripgrep"})
    allowlisted_cleanups: set[str] = field(default_factory=set)      # deleting is opt-in: CLAWOPS_NODE_CLEANUP_ACTIONS
    bearer_token: str | None = None
    # Optional separate token for /v1/maintenance/* so read-only monitoring cannot trigger mutations
    maintenance_token: str | None = None
    dry_run_default: bool = False


def is_safe_bind_address(host: str) -> bool:
    """Allow loopback (127.0.0.1 / ::1) or Headscale CGNAT (100.64.0.0/10)."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    if addr.is_loopback:
        return True
    tailnet = ipaddress.ip_network("100.64.0.0/10")
    return isinstance(addr, ipaddress.IPv4Address) and addr in tailnet


_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),  # privacy-ok
    ipaddress.ip_network("172.16.0.0/12"),  # privacy-ok
    ipaddress.ip_network("192.168.0.0/16"),  # privacy-ok
)


def is_lan_or_tailnet_bind_address(host: str) -> bool:
    """Allow loopback, Headscale 100.64.0.0/10, or exact RFC1918 LAN IP (never 0.0.0.0/public/docs)."""
    if is_safe_bind_address(host):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in _RFC1918_NETWORKS)


def detect_package_manager(which_fn: Callable[[str], str | None] = shutil.which) -> str | None:
    """Detect native Linux package manager (dnf, apt-get, or apk)."""
    for mgr in ("dnf", "apt-get", "apk"):
        if which_fn(mgr):
            return mgr
    return None


# Fixed, non-shell (shell=False) post-install config/service verifiers for real-world services
DEFAULT_SERVICE_VERIFIERS: dict[str, list[str]] = {
    "nginx": ["nginx", "-t"],
    "caddy": ["caddy", "validate", "--config", "/etc/caddy/Caddyfile"],
    "jellyfin": ["systemctl", "is-enabled", "--quiet", "jellyfin"],
}


class PackageInstallerRunner:
    """Safe, serialized, non-shell (shell=False) package installer with snapshot & rollback."""

    def __init__(
        self,
        *,
        pkg_manager: str | None = None,
        run_fn: Callable[[list[str]], tuple[int, str]] | None = None,
        service_verifiers: dict[str, list[str]] | None = None,
    ) -> None:
        self.pkg_manager = pkg_manager or detect_package_manager()
        self._custom_run = run_fn
        self._run = run_fn or self._default_run
        self._service_verifiers = (
            dict(service_verifiers) if service_verifiers is not None else dict(DEFAULT_SERVICE_VERIFIERS)
        )
        # Audit #7 R4: serialize all package-manager invocations across concurrent requests
        self._lock = threading.Lock()

    @staticmethod
    def _default_run(cmd: list[str]) -> tuple[int, str]:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
            out = (proc.stdout + "\n" + proc.stderr).strip()
            return proc.returncode, out
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            return 127, str(exc)

    def _run_query(self, cmd: list[str]) -> tuple[int, str, str]:
        """Run a read-only package query returning (rc, stdout, stderr) so stderr warnings don't pollute stdout."""
        if self._custom_run is not None:
            rc, out = self._custom_run(cmd)
            return rc, out, out
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
            return proc.returncode, proc.stdout, proc.stderr
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            return 127, "", str(exc)

    def _query_package_versions(self, package: str) -> tuple[str, set[str]]:
        """Return ('installed', {v}) | ('multi_version', {v1, ...}) | ('absent', set()) | ('unknown', set()).

        Audit #7 R2: never confuse a failed query (rc 127, locked DB, timeout) with 'absent'.
        Audit #7 R3: for apk, extract actual version from `apk info -v` instead of package name.
        """
        if self.pkg_manager == "dnf":
            rc, stdout, stderr = self._run_query(["rpm", "-q", "--qf", "%{EPOCH}:%{VERSION}-%{RELEASE}\n", package])
            text = stdout.strip()
            if rc == 0 and text:
                versions: set[str] = set()
                for line in text.splitlines():
                    entry = line.strip()
                    if not entry:
                        continue
                    if entry.startswith("(none):"):
                        entry = entry[len("(none):") :]
                    if entry:
                        versions.add(entry)
                if len(versions) == 1:
                    return "installed", versions
                if len(versions) > 1:
                    return "multi_version", versions
                return "unknown", set()
            combined = f"{stdout}\n{stderr}".lower()
            if rc == 1 and "not installed" in combined:
                return "absent", set()
            return "unknown", set()

        if self.pkg_manager == "apt-get":
            rc, stdout, stderr = self._run_query(["dpkg-query", "-W", "-f=${Status}|${Version}\n", package])
            text = stdout.strip()
            if rc == 0 and text:
                installed_vers: set[str] = set()
                saw_absent = False
                for line in text.splitlines():
                    entry = line.strip()
                    if not entry:
                        continue
                    if entry.startswith("install ok installed|"):
                        ver = entry.split("|", 1)[1].strip()
                        if not ver:
                            return "unknown", set()
                        installed_vers.add(ver)
                    elif entry.startswith(("deinstall ", "purge ", "unknown ")):
                        saw_absent = True
                    else:
                        return "unknown", set()
                if len(installed_vers) == 1:
                    return "installed", installed_vers
                if len(installed_vers) > 1:
                    return "multi_version", installed_vers
                if saw_absent:
                    return "absent", set()
                return "unknown", set()
            combined = f"{stdout}\n{stderr}".lower()
            if rc == 1 and ("no packages found" in combined or "not installed" in combined):
                return "absent", set()
            return "unknown", set()

        if self.pkg_manager == "apk":
            rc, stdout, stderr = self._run_query(["apk", "info", "-v", package])
            text = stdout.strip()
            if rc == 0 and text:
                prefix = f"{package}-"
                for line in text.splitlines():
                    entry = line.strip()
                    if entry.startswith(prefix):
                        ver = entry[len(prefix) :].split()[0].strip()
                        if ver and ver != package:
                            return "installed", {ver}
                return "unknown", set()
            combined = f"{stdout}\n{stderr}".lower()
            if rc == 1 and "error:" not in combined and "busy" not in combined and "lock" not in combined:
                return "absent", set()
            return "unknown", set()

        return "unknown", set()

    def query_package_state(self, package: str) -> tuple[str, str | None]:
        """Return ('installed', version) | ('multi_version', None) | ('absent', None) | ('unknown', None)."""
        state, versions = self._query_package_versions(package)
        if state == "installed" and len(versions) == 1:
            return "installed", next(iter(versions))
        return state, None

    def query_installed_version(self, package: str) -> str | None:
        """Return installed package version string or None if absent/unknown."""
        state, ver = self.query_package_state(package)
        return ver if state == "installed" else None

    def _install_cmd(self, package: str, *, to_version: str | None = None) -> list[str]:
        pinned = to_version.strip() if to_version and to_version.strip() != "latest" else None
        if self.pkg_manager == "dnf":
            target = f"{package}-{pinned}" if pinned else package
            return ["dnf", "install", "-y", target]
        if self.pkg_manager == "apt-get":
            if pinned:
                return ["apt-get", "install", "-y", f"{package}={pinned}"]
            return ["apt-get", "install", "-y", package]
        if self.pkg_manager == "apk":
            target = f"{package}={pinned}" if pinned else package
            return ["apk", "add", "--no-cache", target]
        raise RuntimeError("No supported package manager (dnf, apt-get, apk) detected")

    def _rollback_cmd(
        self,
        package: str,
        previous_state: str,
        previous_version: str | None,
    ) -> list[str] | None:
        """Build rollback command ONLY when prior package state is positively known (R2/R3)."""
        if previous_state == "absent":
            if self.pkg_manager == "dnf":
                return ["dnf", "remove", "-y", package]
            if self.pkg_manager == "apt-get":
                return ["apt-get", "remove", "-y", package]
            if self.pkg_manager == "apk":
                return ["apk", "del", package]
            return None
        if previous_state == "installed" and previous_version and previous_version != package:
            if self.pkg_manager == "dnf":
                return ["dnf", "downgrade", "-y", f"{package}-{previous_version}"]
            if self.pkg_manager == "apt-get":
                return [
                    "apt-get",
                    "install",
                    "-y",
                    "--allow-downgrades",
                    f"{package}={previous_version}",
                ]
            if self.pkg_manager == "apk":
                return ["apk", "add", "--no-cache", f"{package}={previous_version}"]
        return None

    def install_or_upgrade(
        self,
        package: str,
        *,
        to_version: str | None = None,
        dry_run: bool = False,
        refuse_downgrade: bool = False,
        verify_fn: Callable[[str], bool] | None = None,
    ) -> dict[str, Any]:
        """Run serialized PREFLIGHT -> RECORD_STATE -> APPLY -> VERIFY -> COMMIT or AUTO-ROLLBACK."""
        with self._lock:
            timeline: list[str] = ["PREFLIGHT"]
            target_version = to_version.strip() if to_version else "latest"
            if not self.pkg_manager:
                return {
                    "package": package,
                    "to_version": target_version,
                    "committed": False,
                    "rolled_back": False,
                    "reason": "no supported package manager detected",
                    "timeline": timeline,
                }

            timeline.append("RECORD_STATE")
            prev_state, prev_ver = self.query_package_state(package)
            if refuse_downgrade and prev_state == "installed" and _is_version_downgrade(prev_ver, target_version):
                return {
                    "package": package,
                    "to_version": target_version,
                    "pkg_manager": self.pkg_manager,
                    "previous_state": prev_state,
                    "previous_version": prev_ver,
                    "installed_version": prev_ver,
                    "committed": False,
                    "rolled_back": False,
                    "downgrade_refused": True,
                    "reason": f"refusing downgrade of '{package}' from {prev_ver} to {target_version}",
                    "timeline": timeline,
                }

            if dry_run:
                planned_cmd = " ".join(self._install_cmd(package, to_version=target_version))
                if prev_state in ("unknown", "multi_version"):
                    detail = (
                        f"multiple versions of {package} are installed"
                        if prev_state == "multi_version"
                        else f"unable to determine prior package state for {package}"
                    )
                    return {
                        "package": package,
                        "to_version": target_version,
                        "pkg_manager": self.pkg_manager,
                        "previous_state": prev_state,
                        "previous_version": None,
                        "installed_version": None,
                        "committed": False,
                        "rolled_back": False,
                        "dry_run": True,
                        "would_refuse": True,
                        "reason": (
                            f"dry-run: live run would refuse ({detail}); "
                            f"planned command would be {planned_cmd}"
                        ),
                        "timeline": timeline + ["DRY_RUN"],
                    }
                return {
                    "package": package,
                    "to_version": target_version,
                    "pkg_manager": self.pkg_manager,
                    "previous_state": prev_state,
                    "previous_version": prev_ver,
                    "installed_version": prev_ver,
                    "committed": False,
                    "rolled_back": False,
                    "dry_run": True,
                    "would_refuse": False,
                    "reason": f"dry-run: would run {planned_cmd}",
                    "timeline": timeline + ["DRY_RUN"],
                }

            # Audit #7 R2/R3: fail closed before mutating when prior package state is unknown or multi-version
            if prev_state in ("unknown", "multi_version"):
                reason = (
                    f"multiple versions of {package} are installed; "
                    "refusing automated install/upgrade to avoid ambiguous rollback"
                    if prev_state == "multi_version"
                    else f"unable to determine prior package state for {package}; "
                    "refusing install to avoid unsafe rollback"
                )
                return {
                    "package": package,
                    "to_version": target_version,
                    "pkg_manager": self.pkg_manager,
                    "previous_state": prev_state,
                    "previous_version": None,
                    "installed_version": None,
                    "committed": False,
                    "rolled_back": False,
                    "reason": reason,
                    "timeline": timeline,
                }

            timeline.append("APPLY")
            rc, apply_out = self._run(self._install_cmd(package, to_version=target_version))
            if rc != 0:
                rb_cmd = self._rollback_cmd(package, prev_state, prev_ver)
                if rb_cmd is not None:
                    timeline.append("ROLLBACK")
                    rb_rc, _ = self._run(rb_cmd)
                    rolled_back = rb_rc == 0
                else:
                    rolled_back = False
                return {
                    "package": package,
                    "to_version": target_version,
                    "pkg_manager": self.pkg_manager,
                    "previous_state": prev_state,
                    "previous_version": prev_ver,
                    "installed_version": self.query_installed_version(package),
                    "committed": False,
                    "rolled_back": rolled_back,
                    "reason": f"install exited {rc}: {redact_text(apply_out[:200])[0]}",
                    "timeline": timeline,
                }

            timeline.append("VERIFY")
            new_state, new_vers = self._query_package_versions(package)
            new_ver: str | None = None
            if new_state == "installed" and len(new_vers) == 1:
                new_ver = next(iter(new_vers))
            elif new_state == "multi_version" and prev_state == "installed" and prev_ver in new_vers:
                added = sorted(new_vers - {prev_ver})
                if added and (target_version == "latest" or target_version in added):
                    new_ver = target_version if target_version in added else added[-1]
            verify_error = ""
            if new_ver is not None:
                if verify_fn is not None:
                    verified = bool(verify_fn(package))
                elif package in self._service_verifiers:
                    v_cmd = list(self._service_verifiers[package])
                    v_rc, v_out = self._run(v_cmd)
                    verified = v_rc == 0
                    if not verified:
                        verify_error = f" ({' '.join(v_cmd)} exit={v_rc}: {redact_text(v_out[:120])[0]})"
                else:
                    verified = True
            else:
                verified = False
            if verified:
                timeline.append("COMMIT")
                return {
                    "package": package,
                    "to_version": target_version,
                    "pkg_manager": self.pkg_manager,
                    "previous_state": prev_state,
                    "previous_version": prev_ver,
                    "installed_version": new_ver,
                    "committed": True,
                    "rolled_back": False,
                    "reason": f"verified {package} ({new_ver}) via {self.pkg_manager}",
                    "timeline": timeline,
                }

            rb_cmd = self._rollback_cmd(package, prev_state, prev_ver)
            if rb_cmd is not None:
                timeline.append("ROLLBACK")
                rb_rc, rb_out = self._run(rb_cmd)
                rolled_back = rb_rc == 0
                rb_detail = f"rollback exit={rb_rc} ({redact_text(rb_out[:160])[0]})"
            else:
                rolled_back = False
                rb_detail = "rollback skipped (prior state unknown)"
            return {
                "package": package,
                "to_version": target_version,
                "pkg_manager": self.pkg_manager,
                "previous_state": prev_state,
                "previous_version": prev_ver,
                "installed_version": self.query_installed_version(package),
                "committed": False,
                "rolled_back": rolled_back,
                "reason": f"post-install verify failed for {package}{verify_error}; {rb_detail}",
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
    body_read_timeout_s: float = _BODY_READ_TIMEOUT_S,
) -> FastAPI:
    """Build the strictly typed clawops-node FastAPI application (fail-closed auth, zero /exec)."""
    cfg = policy or NodeAgentPolicy()
    # Audit #4 N1, Audit #7 R1, Audit #14 N9: fail closed on missing or weak (<16 char) Bearer tokens
    raw_token = (cfg.bearer_token or "").strip()
    if len(raw_token) < _MIN_BEARER_TOKEN_LEN:
        raise ValueError(
            f"NodeAgentPolicy.bearer_token must be at least {_MIN_BEARER_TOKEN_LEN} characters "
            "(auth cannot fail open or use weak tokens)"
        )

    expected_bytes = f"Bearer {raw_token}".encode("utf-8")
    maint_raw = (cfg.maintenance_token or "").strip()
    if cfg.maintenance_token is not None and len(maint_raw) < _MIN_BEARER_TOKEN_LEN:
        raise ValueError(
            f"NodeAgentPolicy.maintenance_token must be at least {_MIN_BEARER_TOKEN_LEN} characters"
        )
    maint_expected_bytes = f"Bearer {maint_raw}".encode("utf-8") if maint_raw else expected_bytes
    diag_cb = diagnose_fn or _default_diagnose
    restart_cb = restart_fn or _default_restart
    pkg_runner = package_runner or PackageInstallerRunner()

    # Audit #4 N4: disable unauthenticated OpenAPI/Swagger/ReDoc endpoints
    app = FastAPI(
        title="ClawOps Node Agent (Zero-Exec Typed Maintenance API)",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.exception_handler(RequestValidationError)
    async def _bad_input(_request: Request, _exc: RequestValidationError) -> JSONResponse:
        # Never reflect offending input values/secrets in 422 responses.
        return JSONResponse(status_code=422, content={"detail": "bad request"})

    def _is_authorized_header(authorization: str | None, *, require_maintenance: bool = False) -> bool:
        if not authorization:
            return False
        # Audit #4 N2: compare bytes so non-ASCII headers return 401 instead of TypeError 500
        try:
            got_bytes = authorization.encode("utf-8")
        except UnicodeEncodeError:
            return False
        if require_maintenance:
            return hmac.compare_digest(got_bytes, maint_expected_bytes)
        return hmac.compare_digest(got_bytes, expected_bytes) or hmac.compare_digest(got_bytes, maint_expected_bytes)

    _conn_lock = threading.Lock()
    _active_total = 0
    _active_by_client: dict[str, int] = {}

    @app.middleware("http")
    async def _auth_and_body_limit_middleware(request: Request, call_next: Any) -> Any:
        nonlocal _active_total
        client_ip = request.client.host if request.client and request.client.host else "unknown"
        with _conn_lock:
            if _active_total >= _MAX_CONCURRENT_TOTAL:
                return JSONResponse(status_code=503, content={"detail": "server busy"})
            if _active_by_client.get(client_ip, 0) >= _MAX_CONCURRENT_PER_CLIENT:
                return JSONResponse(status_code=429, content={"detail": "too many concurrent requests"})
            _active_total += 1
            _active_by_client[client_ip] = _active_by_client.get(client_ip, 0) + 1
        try:
            # Audit #14 N8: verify Bearer token and cap body size BEFORE FastAPI parses bodies or
            # validates query params so unauthenticated callers never receive 422 schema reports.
            norm_path = re.sub(r"/+", "/", request.url.path)
            is_maint_path = norm_path.startswith("/v1/maintenance/") or request.method != "GET"
            if not _is_authorized_header(request.headers.get("authorization"), require_maintenance=is_maint_path):
                return JSONResponse(status_code=401, content={"detail": "unauthorized"})
            content_length = request.headers.get("content-length")
            if content_length is not None:
                try:
                    cl = int(content_length)
                except ValueError:
                    return JSONResponse(status_code=400, content={"detail": "invalid content-length"})
                if cl < 0 or cl > _MAX_REQUEST_BODY_BYTES:
                    return JSONResponse(status_code=413, content={"detail": "request body too large"})
            if request.method in ("POST", "PUT", "PATCH"):
                # Enforce BOTH byte cap and total read deadline (stops slow-drip slot starvation)
                async def _read_bounded() -> bytes | None:
                    buf = bytearray()
                    async for chunk in request.stream():
                        buf.extend(chunk)
                        if len(buf) > _MAX_REQUEST_BODY_BYTES:
                            return None
                    return bytes(buf)

                try:
                    body_bytes = await asyncio.wait_for(_read_bounded(), timeout=body_read_timeout_s)
                except asyncio.TimeoutError:
                    return JSONResponse(status_code=408, content={"detail": "request body timeout"})
                if body_bytes is None:
                    return JSONResponse(status_code=413, content={"detail": "request body too large"})
                request._body = body_bytes
            return await call_next(request)
        finally:
            with _conn_lock:
                _active_total = max(0, _active_total - 1)
                rem = _active_by_client.get(client_ip, 1) - 1
                if rem <= 0:
                    _active_by_client.pop(client_ip, None)
                else:
                    _active_by_client[client_ip] = rem

    def _check_auth(authorization: str | None, *, require_maintenance: bool = False) -> None:
        if not _is_authorized_header(authorization, require_maintenance=require_maintenance):
            raise HTTPException(status_code=401, detail="unauthorized")

    def _has_control_chars(raw: str) -> bool:
        return any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)

    def _validate_unit(name: str, allowlist: set[str]) -> str:
        if _has_control_chars(name):
            raise HTTPException(status_code=400, detail="invalid service/target name")
        clean = name.strip().removesuffix(".service")
        if not _UNIT_NAME_RE.match(clean) or clean.startswith("-") or ".." in clean:
            raise HTTPException(status_code=400, detail="invalid service/target name")
        if clean not in allowlist:
            raise HTTPException(
                status_code=403,
                detail=f"'{clean}' is not in this node's local allowlist",
            )
        return clean

    def _validate_package(name: str) -> str:
        if _has_control_chars(name):
            raise HTTPException(status_code=400, detail="invalid package name")
        clean = name.strip()
        if not _PKG_NAME_RE.match(clean) or ".." in clean:
            raise HTTPException(status_code=400, detail="invalid package name")
        if clean not in cfg.allowlisted_packages:
            raise HTTPException(
                status_code=403,
                detail=f"package '{clean}' is not in this node's local allowlisted_packages",
            )
        return clean

    def _validate_version(version: str) -> str:
        if _has_control_chars(version):
            raise HTTPException(status_code=400, detail="invalid version format")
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
            "pkg_manager": pkg_runner.pkg_manager,
            "allowlisted_services": sorted(cfg.allowlisted_services),
            "allowlisted_upgrades": sorted(cfg.allowlisted_upgrades),
            "allowlisted_packages": sorted(cfg.allowlisted_packages),
            "allowlisted_cleanups": sorted(cfg.allowlisted_cleanups),
            "usb_ups_devices": [u.to_public_dict() for u in scan_sysfs_usb_ups(host=cfg.node_name)],
        }

    @app.get("/v1/diagnose")
    def diagnose(
        unit: str,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(authorization)
        clean_unit = _validate_unit(unit, cfg.allowlisted_services)
        try:
            raw_lines = diag_cb(clean_unit)
        except Exception as exc:  # noqa: BLE001
            logger.error("node=%s action=diagnose unit=%s err=%s", cfg.node_name, clean_unit, redact_text(str(exc))[0])
            raise HTTPException(status_code=500, detail="diagnose failed") from None
        redacted_lines = [text for text, _ in redact_log_lines(raw_lines[:40])]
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
        _check_auth(authorization, require_maintenance=True)
        clean_svc = _validate_unit(req.service, cfg.allowlisted_services)
        dry_run = req.dry_run or cfg.dry_run_default
        logger.info("node=%s action=restart service=%s dry_run=%s status=started", cfg.node_name, clean_svc, dry_run)
        if dry_run:
            return {
                "node": cfg.node_name,
                "service": clean_svc,
                "restarted": False,
                "dry_run": True,
                "detail": f"dry-run: would restart {clean_svc}",
            }
        try:
            ok, detail = restart_cb(clean_svc)
        except Exception as exc:  # noqa: BLE001
            logger.error("node=%s action=restart service=%s err=%s", cfg.node_name, clean_svc, redact_text(str(exc))[0])
            raise HTTPException(status_code=500, detail="restart failed") from None
        safe_detail = redact_text(detail)[0]
        logger.info(
            "node=%s action=restart service=%s ok=%s detail=%s",
            cfg.node_name,
            clean_svc,
            ok,
            safe_detail,
        )
        if not ok:
            raise HTTPException(status_code=500, detail=f"restart failed: {safe_detail}")
        return {"node": cfg.node_name, "service": clean_svc, "restarted": True, "dry_run": False, "detail": safe_detail}

    @app.post("/v1/maintenance/install")
    def maintenance_install(
        req: InstallRequest,
        authorization: str | None = Header(default=None),
    ) -> Any:
        _check_auth(authorization, require_maintenance=True)
        clean_pkg = _validate_package(req.package)
        dry_run = req.dry_run or cfg.dry_run_default
        logger.info(
            "node=%s action=install package=%s dry_run=%s status=started",
            cfg.node_name,
            clean_pkg,
            dry_run,
        )
        result = pkg_runner.install_or_upgrade(clean_pkg, dry_run=dry_run)
        logger.info(
            "node=%s action=install package=%s committed=%s rolled_back=%s",
            cfg.node_name,
            clean_pkg,
            result.get("committed"),
            result.get("rolled_back"),
        )
        payload = {"node": cfg.node_name, **result}
        if not dry_run and not result.get("committed"):
            return JSONResponse(status_code=500, content=payload)
        return payload

    @app.post("/v1/maintenance/upgrade")
    def maintenance_upgrade(
        req: UpgradeRequest,
        authorization: str | None = Header(default=None),
    ) -> Any:
        _check_auth(authorization, require_maintenance=True)
        clean_target = _validate_unit(req.target, cfg.allowlisted_upgrades)
        clean_ver = _validate_version(req.to_version)
        dry_run = req.dry_run or cfg.dry_run_default
        logger.info(
            "node=%s action=upgrade target=%s to_version=%s dry_run=%s status=started",
            cfg.node_name,
            clean_target,
            clean_ver,
            dry_run,
        )
        if upgrade_fn is not None:
            if dry_run:
                return {
                    "node": cfg.node_name,
                    "target": clean_target,
                    "to_version": clean_ver,
                    "committed": False,
                    "rolled_back": False,
                    "dry_run": True,
                    "reason": f"dry-run: would upgrade {clean_target} to {clean_ver}",
                }
            try:
                res = upgrade_fn(clean_target, clean_ver)
            except Exception as exc:  # noqa: BLE001
                logger.error("node=%s action=upgrade target=%s err=%s", cfg.node_name, clean_target, redact_text(str(exc))[0])
                raise HTTPException(status_code=500, detail="upgrade failed") from None
            logger.info(
                "node=%s action=upgrade target=%s to_version=%s result=%s",
                cfg.node_name,
                clean_target,
                clean_ver,
                res.get("committed"),
            )
            return res
        if clean_target in cfg.allowlisted_packages:
            # Atomic serialized downgrade check + upgrade under pkg_runner._lock (Audit #7 R4/R5)
            result = pkg_runner.install_or_upgrade(
                clean_target,
                to_version=clean_ver,
                dry_run=dry_run,
                refuse_downgrade=True,
            )
            if result.get("downgrade_refused"):
                raise HTTPException(status_code=409, detail=result["reason"])
            logger.info(
                "node=%s action=upgrade target=%s to_version=%s committed=%s rolled_back=%s",
                cfg.node_name,
                clean_target,
                clean_ver,
                result.get("committed"),
                result.get("rolled_back"),
            )
            payload = {"node": cfg.node_name, **result}
            if not dry_run and not result.get("committed"):
                return JSONResponse(status_code=500, content=payload)
            return payload
        return {
            "node": cfg.node_name,
            "target": clean_target,
            "to_version": clean_ver,
            "committed": False,
            "rolled_back": False,
            "reason": "no host upgrade runner configured on this node",
        }

    @app.post("/v1/maintenance/cleanup")
    def maintenance_cleanup(
        req: CleanupRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _check_auth(authorization, require_maintenance=True)
        try:
            clean_actions = validate_cleanup_actions(req.actions)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        disallowed = [a for a in clean_actions if a not in cfg.allowlisted_cleanups or a not in ALLOWED_CLEANUP_ACTIONS]
        if disallowed:
            raise HTTPException(
                status_code=403,
                detail=f"cleanup action(s) not in this node's allowlisted_cleanups: {', '.join(disallowed)}",
            )
        if not 1 <= req.max_age_days <= 90:
            raise HTTPException(status_code=400, detail="max_age_days must be between 1 and 90")

        dry_run = req.dry_run or cfg.dry_run_default
        usage_before = shutil.disk_usage("/")
        pct_before = round((usage_before.used / usage_before.total) * 100.0, 1) if usage_before.total else 0.0
        results: list[dict[str, Any]] = []
        with pkg_runner._lock:
            for act in clean_actions:
                ok, nbytes, preview, detail = execute_local_cleanup_action(
                    act,
                    dry_run=dry_run,
                    max_age_days=req.max_age_days,
                    run_fn=pkg_runner._run,
                )
                status = ("planned" if dry_run else "applied") if ok else "failed"
                logger.info(
                    "node=%s action=cleanup kind=%s dry_run=%s status=%s bytes=%s",
                    cfg.node_name,
                    act,
                    dry_run,
                    status,
                    nbytes,
                )
                results.append(
                    {
                        "action": act,
                        "dry_run": dry_run,
                        "status": status,
                        "command_preview": preview,
                        "reclaimable_bytes": nbytes if dry_run else 0,
                        "reclaimed_bytes": 0 if dry_run else nbytes,
                        "detail": redact_text(detail)[0],
                    }
                )
        usage_after = shutil.disk_usage("/")
        pct_after = round((usage_after.used / usage_after.total) * 100.0, 1) if usage_after.total else 0.0
        return {
            "node": cfg.node_name,
            "dry_run": dry_run,
            "disk_root_pct_before": pct_before,
            "disk_root_pct_after": pct_after,
            "results": results,
        }

    return app


def main() -> None:
    bind_host = os.environ.get("CLAWOPS_NODE_BIND", "127.0.0.1")
    raw_port = os.environ.get("CLAWOPS_NODE_PORT", "18445").strip()
    try:
        port = int(raw_port)
    except ValueError:
        raise SystemExit(f"Invalid CLAWOPS_NODE_PORT {raw_port!r}: must be an integer in 1..65535.") from None
    if not 1 <= port <= 65535:
        raise SystemExit(f"Invalid CLAWOPS_NODE_PORT {port}: must be in 1..65535.")
    allow_lan = os.environ.get("CLAWOPS_NODE_ALLOW_LAN_BIND", "0") == "1"
    allow_insecure = os.environ.get("CLAWOPS_NODE_ALLOW_ANY_BIND", "0") == "1"
    token = os.environ.get("CLAWOPS_NODE_TOKEN", "").strip()
    maint_token_raw = os.environ.get("CLAWOPS_NODE_MAINTENANCE_TOKEN", "").strip()

    # Audit #4 N1, Audit #7 R1, Audit #14 N9: never start without a strong Bearer token
    if len(token) < _MIN_BEARER_TOKEN_LEN:
        raise SystemExit(
            f"Refusing to start clawops-node without a strong CLAWOPS_NODE_TOKEN "
            f"(>= {_MIN_BEARER_TOKEN_LEN} characters)."
        )
    if maint_token_raw and len(maint_token_raw) < _MIN_BEARER_TOKEN_LEN:
        raise SystemExit(
            f"Refusing to start clawops-node with weak CLAWOPS_NODE_MAINTENANCE_TOKEN "
            f"(>= {_MIN_BEARER_TOKEN_LEN} characters)."
        )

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
        s.strip().removesuffix(".service")
        for s in os.environ.get("CLAWOPS_NODE_SERVICES", "nginx,caddy").split(",")
        if s.strip().removesuffix(".service")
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
    cleanups = [c.strip() for c in os.environ.get("CLAWOPS_NODE_CLEANUP_ACTIONS", "").split(",") if c.strip()]
    try:
        cleanups = validate_cleanup_actions(cleanups) if cleanups else []
    except ValueError as exc:
        raise SystemExit(f"CLAWOPS_NODE_CLEANUP_ACTIONS: {exc}") from None
    policy = NodeAgentPolicy(
        node_name=os.environ.get("CLAWOPS_NODE_NAME", "staging-node"),
        allowlisted_services=services,
        allowlisted_upgrades=upgrades,
        allowlisted_packages=packages,
        allowlisted_cleanups=set(cleanups),
        bearer_token=token,
        maintenance_token=maint_token_raw or None,
        dry_run_default=os.environ.get("CLAWOPS_NODE_DRY_RUN", "0") == "1",
    )
    uvicorn.run(
        create_node_agent_app(policy),
        host=bind_host,
        port=port,
        log_level="warning",
        timeout_keep_alive=5,
        limit_concurrency=_MAX_CONCURRENT_TOTAL,
        h11_max_incomplete_event_size=16384,
    )


if __name__ == "__main__":
    main()
