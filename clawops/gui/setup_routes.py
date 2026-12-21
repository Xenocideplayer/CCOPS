"""Setup page API: scan the local network, review what was found, build a config.

Scanning is user-initiated, private-range only and read-only (see clawops.discovery).
Nothing here writes a file: the config is returned as text for the operator to save,
or written by `clawops setup`. Secrets are never accepted; only environment variable
names appear in the output.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from clawops import discovery
from clawops.config import ClawOpsConfig

Scanner = Callable[..., discovery.ScanResult]


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    network: str | None = Field(default=None, max_length=64)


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
        self.started = 0.0
        self.finished = 0.0

    def run(self, network: str) -> None:
        def progress(phase: str, done: int, total: int) -> None:
            self.status.update(phase=phase, done=done, total=total)
        try:
            known = discovery.monitored_hosts(self.config)
            kwargs: dict[str, Any] = {"progress": progress, "cancel": self.cancel, "monitored_hosts": known}
            self.result = self.scanner(network, **kwargs)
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
        with st.lock:
            if st.status["state"] == "scanning":
                raise HTTPException(409, "A scan is already running.")
            st.cancel.clear()
            st.result = None
            st.started, st.finished = time.time(), 0.0
            st.status.update(state="scanning", phase="Starting", done=0, total=0, error=None)
            st.thread = threading.Thread(target=st.run, args=(network,), name="clawops-scan", daemon=True)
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
