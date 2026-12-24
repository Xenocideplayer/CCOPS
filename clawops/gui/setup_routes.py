"""Setup page API: scan the local network, review what was found, build a config.

Scanning is user-initiated, private-range only and read-only (see clawops.discovery).
Nothing here writes a file: the config is returned as text for the operator to save,
or written by `clawops setup`. Secrets are never accepted; only environment variable
names appear in the output.

Saved credentials follow the same rules as `clawops discover`: they go only over https, only to a host
that is in the loaded config or that the operator typed in this request, and the certificate is verified
unless the request says otherwise. What a scanned device says about itself never earns it a credential.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from clawops import discovery, gateway_discovery
from clawops.config import ClawOpsConfig
from clawops.usb_ups import scan_sysfs_usb_ups

Scanner = Callable[..., discovery.ScanResult]


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    network: str | None = Field(default=None, max_length=64)
    use_gateway: bool = False
    use_proxmox: bool = False
    gateway_host: str | None = Field(default=None, max_length=45)
    proxmox_host: str | None = Field(default=None, max_length=200)
    insecure_tls: bool = False


def _proxmox_url(typed: str) -> str:
    """`host`, `host:port` or `https://host:port` as an https URL (port 8006 by default). ValueError otherwise."""
    raw = typed.strip()
    parts = urlsplit(raw if "://" in raw else f"https://{raw}")
    if parts.scheme != "https":
        raise ValueError("The Proxmox token is only sent over https.")
    if (not parts.hostname or "@" in parts.netloc or parts.path not in ("", "/") or parts.query or parts.fragment
            or any(c.isspace() or c == "\\" for c in raw)):
        raise ValueError("Enter the Proxmox host as a name or address, optionally with a port.")
    validated = gateway_discovery.validate_proxmox_host(parts.hostname)
    host = f"[{validated}]" if ":" in validated else validated
    return f"https://{host}:{parts.port or 8006}"       # .port raises ValueError when it is out of range


def _query_note(what: str, exc: Exception) -> str:
    hint = " Its certificate could not be verified." if "CERTIFICATE_VERIFY_FAILED" in str(exc) else ""
    return f"{what} query failed ({type(exc).__name__}).{hint}"


class PickedDevice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(max_length=45)
    name: str = Field(max_length=64)


class BuildRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    devices: list[PickedDevice] = Field(min_length=1, max_length=64)


class SetupState:
    def __init__(self, config: ClawOpsConfig, scanner: Scanner, demo: bool) -> None:
        self.config = config
        self.scanner = scanner
        self.demo = demo
        self.lock = threading.Lock()
        self.cancel = threading.Event()
        self.thread: threading.Thread | None = None
        self.status: dict[str, Any] = {"state": "idle", "phase": "", "done": 0, "total": 0, "error": None}
        self.result: discovery.ScanResult | None = None
        self.gateway_info: dict[str, Any] | None = None
        self.proxmox_cluster: dict[str, Any] | None = None
        self.usb_ups_devices: list[dict[str, str]] = []
        self.credential_notes: list[str] = []
        self.started = 0.0
        self.finished = 0.0

    def _proxmox_seed(self, typed_url: str | None) -> tuple[str, str, str] | None:
        """(url, token id variable, token secret variable) of the host the token may go to; never a scanned one."""
        if typed_url:
            return typed_url, "PROXMOX_TOKEN_ID", "PROXMOX_TOKEN_SECRET"
        for t in self.config.proxmox_targets:
            if urlsplit(t.url).scheme == "https":
                return t.url, t.token_id_env, t.token_secret_env
        return None

    def run(self, network: str, *, use_gateway: bool = False, use_proxmox: bool = False,
            gateway_host: str | None = None, proxmox_url: str | None = None, insecure_tls: bool = False) -> None:
        def progress(phase: str, done: int, total: int) -> None:
            self.status.update(phase=phase, done=done, total=total)
        try:
            known = discovery.monitored_hosts(self.config)
            kwargs: dict[str, Any] = {"progress": progress, "cancel": self.cancel, "monitored_hosts": known}
            gw = None
            topo = None
            combined_hints: dict[str, dict[str, str]] = {}
            self.gateway_info = None
            self.proxmox_cluster = None
            self.usb_ups_devices = []
            self.credential_notes = notes = []

            if not self.demo:
                self.usb_ups_devices = [u.to_public_dict() for u in scan_sysfs_usb_ups(host=self.config.workstation.name)]
                if use_gateway:
                    progress("Checking gateway", 0, 1)
                    gw = gateway_discovery.probe_gateway(gateway_host)
                    if gw is not None:
                        self.gateway_info = {
                            "ip": gw.ip,
                            "vendor": gw.vendor,
                            "label": gw.label,
                            "supported_topology": gw.supported_topology,
                            "local_domain": "",
                        }
                        if gw.supported_topology and gw.vendor == "unifi":
                            trusted = {gateway_host.lower()} if gateway_host else set()
                            if self.config.unifi is not None:
                                trusted.add((urlsplit(self.config.unifi.url).hostname or "").lower())
                            dest = urlsplit(gw.url)
                            api_key = ""
                            if dest.scheme != "https":
                                notes.append("UniFi API key not sent: the gateway does not answer over https.")
                            elif not dest.hostname or dest.hostname.lower() not in trusted:
                                notes.append("UniFi API key not sent: this gateway was only found by scanning. "
                                             "Type its address to allow it.")
                            else:
                                api_key = gateway_discovery.resolve_secret(gw.default_secret_env)
                                if not api_key:
                                    notes.append(f"No saved UniFi API key ({gw.default_secret_env}).")
                            if api_key:
                                try:
                                    topo = gateway_discovery.query_unifi_topology(gw, api_key, verify_tls=not insecure_tls)
                                    combined_hints.update(topo.discovery_hints())
                                    self.gateway_info["local_domain"] = topo.local_domain
                                    self.gateway_info["clients"] = topo.client_count
                                    self.gateway_info["infra"] = topo.infra_count
                                except Exception as exc:
                                    notes.append(_query_note("UniFi gateway", exc))
                    if gw is None or not (gw.supported_topology and gw.vendor == "unifi"):
                        notes.append("UniFi API key not sent: no UniFi gateway answered at that address.")
                if self.scanner is discovery.scan:
                    kwargs["gateway_ip"] = gw.ip if gw else ""
                    kwargs["gateway_hints"] = combined_hints

            res = self.scanner(network, **kwargs)

            if not self.demo and use_proxmox and self.scanner is discovery.scan:
                seed = self._proxmox_seed(proxmox_url)
                tok_id = tok_sec = ""
                if seed is None:
                    notes.append("Proxmox token not sent: no Proxmox host is configured over https. "
                                 "Type its address to allow it.")
                else:
                    seed_pve, id_env, secret_env = seed
                    tok_id = gateway_discovery.resolve_secret(id_env)
                    tok_sec = gateway_discovery.resolve_secret(secret_env)
                    if not (tok_id and tok_sec):
                        notes.append(f"No saved Proxmox token ({id_env}, {secret_env}).")
                if tok_id and tok_sec:
                    try:
                        progress("Querying Proxmox cluster", 0, 1)
                        pve_topo = gateway_discovery.query_proxmox_cluster_topology(
                            seed_pve,
                            tok_id,
                            tok_sec,
                            mac_to_ip=topo.mac_to_ip if topo else None,
                            verify_tls=not insecure_tls,
                        )
                        mapped = sum(1 for g in pve_topo.guests if g.ips)
                        running = sum(1 for g in pve_topo.guests if g.status == "running")
                        self.proxmox_cluster = {
                            "cluster_name": pve_topo.cluster_name or "standalone",
                            "quorate": pve_topo.quorate,
                            "node_count": len(pve_topo.nodes),
                            "running_guests": running,
                            "mapped_guests": mapped,
                            "permission_warning": pve_topo.permission_warning,
                        }
                        self.usb_ups_devices.extend(pve_topo.usb_ups_devices)
                        pve_hints = pve_topo.discovery_hints()
                        if pve_hints:
                            kwargs["gateway_hints"] = {**combined_hints, **pve_hints}
                            res = self.scanner(network, **kwargs)
                    except Exception as exc:
                        notes.append(_query_note("Proxmox", exc))

            self.result = res
            self.status.update(state="done", error=None)
        except discovery.ScanError as exc:
            self.status.update(state="error", error=str(exc))
        except Exception as exc:  # never leak device text or paths
            self.status.update(state="error", error=f"The scan failed ({type(exc).__name__}).")
        finally:
            self.finished = time.time()

    def snapshot(self, mask: bool = False) -> dict[str, Any]:
        r = self.result
        elapsed = (self.finished or time.time()) - self.started if self.started else 0
        gw_out = dict(self.gateway_info) if self.gateway_info else None
        if gw_out and mask and gw_out.get("ip"):
            gw_out["ip"] = discovery.mask_ip(str(gw_out["ip"]))
        return {
            **self.status,
            "elapsed": round(elapsed, 1),
            "demo": self.demo,
            "detected_network": None if self.demo else discovery.detect_network(),
            "network": r.network if r else None,
            "hosts_scanned": r.hosts_scanned if r else 0,
            "alive": r.alive if r else 0,
            "truncated": bool(r and r.truncated),
            "devices": [d.public(mask=mask) for d in r.devices] if r else [],
            "configured": discovery.configured_targets(self.config),
            "gateway": gw_out,
            "proxmox_cluster": self.proxmox_cluster,
            "usb_ups_devices": list(self.usb_ups_devices),
            "credential_notes": list(self.credential_notes),
        }


def register(app: FastAPI, config: ClawOpsConfig, *, demo: bool, scanner: Scanner | None = None) -> SetupState:
    if scanner is None:
        if demo:
            from clawops.demo.gui_feed import demo_scan
            scanner = demo_scan
        else:
            scanner = discovery.scan
    st = SetupState(config, scanner, demo)

    @app.get("/api/setup")
    def setup_state() -> dict[str, Any]:
        return st.snapshot()

    @app.post("/api/setup/scan")
    def setup_scan(body: ScanRequest) -> dict[str, Any]:
        network = body.network or ("192.0.2.0/24" if demo else discovery.detect_network())
        if not network:
            raise HTTPException(400, "Could not work out your network. Enter one, for example 192.168.1.0/24.")  # privacy-ok
        if not demo:
            try:
                discovery.parse_network(network)
            except discovery.ScanError as exc:
                raise HTTPException(400, str(exc)) from exc
        try:
            proxmox_url = _proxmox_url(body.proxmox_host) if body.proxmox_host and body.proxmox_host.strip() else None
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        with st.lock:
            if st.status["state"] == "scanning":
                raise HTTPException(409, "A scan is already running.")
            st.cancel.clear()
            st.result = None
            st.started, st.finished = time.time(), 0.0
            st.status.update(state="scanning", phase="Starting", done=0, total=0, error=None)
            st.thread = threading.Thread(
                target=st.run,
                args=(network,),
                kwargs={"use_gateway": body.use_gateway, "use_proxmox": body.use_proxmox,
                        "gateway_host": (body.gateway_host or "").strip() or None, "proxmox_url": proxmox_url,
                        "insecure_tls": body.insecure_tls},
                name="clawops-scan",
                daemon=True,
            )
            st.thread.start()
        return st.snapshot()

    @app.post("/api/setup/cancel")
    def setup_cancel() -> dict[str, Any]:
        st.cancel.set()
        return st.snapshot()

    @app.post("/api/setup/config")
    def setup_config(body: BuildRequest) -> dict[str, Any]:
        if st.result is None:
            raise HTTPException(409, "Run a scan first.")
        by_id = {d.id: d for d in st.result.devices}
        picks: list[discovery.Selection] = []
        for p in body.devices:
            if p.id not in by_id:
                raise HTTPException(400, "Unknown device. Scan again.")
            picks.append(discovery.Selection(by_id[p.id], p.name))
        try:
            cfg, needs, notes = discovery.build_config(picks)
        except ValueError as exc:
            return {"valid": False, "error": str(exc)[:300], "yaml": "", "needs": [], "notes": []}
        return {"valid": True, "error": None, "yaml": discovery.render_yaml(cfg, needs, notes),
                "needs": needs, "notes": notes, "file": "config/clawops.local.yaml"}

    return st
