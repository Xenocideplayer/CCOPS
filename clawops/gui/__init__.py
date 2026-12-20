"""Optional local web dashboard for ClawCenterOPS (``clawops gui``).

Read-only by design, exactly like the terminal dashboard. It can poll, graph,
preview and classify. It cannot execute a command, approve a gate verdict,
update a target or roll one back. It binds to loopback only, checks the Host
header against DNS rebinding, and requires a per-run token on every API call.
"""

from __future__ import annotations

import hmac
import secrets
import shutil
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from clawops import __version__
from clawops.collector import CollectorEngine
from clawops.config import ClawOpsConfig
from clawops.gatekeeper import CommandSafetyGate
from clawops.scrubber import redact_text
from clawops.store import StateStore
from clawops.tui import (
    HELP, Fleet, _count, _faults, _health, _metrics, _missing_evidence, _node_reason, _number,
    _readings, answer, recent_decisions,
)

if TYPE_CHECKING:  # demo code is never imported by the live GUI at module level
    from clawops.demo.gui_feed import DemoFeed

STATIC_DIR = Path(__file__).parent / "static"
STATIC_FILES = {
    "app.js": "text/javascript",
    "layout.js": "text/javascript",
    "app.css": "text/css",
    "favicon.svg": "image/svg+xml",
}
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
HEALTH_ORDER = ("healthy", "degraded", "critical", "unknown")
# Numeric readings the browser may chart, with their sane upper bounds.
CHART_METRICS: dict[str, float] = {
    "cpu_pct": 100, "mem_pct": 100, "disk_root_pct": 100, "max_temp_c": 250,
    "power_watts": 100000, "max_fan_rpm": 100000, "temp_c": 250, "percentage_used": 255,
    "battery_charge_pct": 100, "battery_runtime_s": 10**7, "online_nodes": 10**6,
    "total_nodes": 10**6, "expired_key_count": 10**6,
}
RANGES_MINUTES = {5, 15, 60, 360, 1440}


def clean(config: ClawOpsConfig, value: object, limit: int = 160) -> str:
    """Redact, strip terminal controls and bound a string before it leaves the server."""
    text, _ = redact_text(str(value), config.redaction)
    return "".join(c if c.isprintable() else " " for c in text)[:limit]


def _host_name(host: str) -> str:
    host = host.strip().lower()
    return host[: host.index("]") + 1] if host.startswith("[") and "]" in host else host.split(":")[0]


class AskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request: str = Field(min_length=1, max_length=160)


class GateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    command: str = Field(min_length=1, max_length=500)
    scope: str = Field(min_length=1, max_length=200)
    allow_targets: list[str] = Field(default_factory=list, max_length=20)
    wan2: bool = False
    ups_battery: bool = False
    use_llm: bool = False


class ScenarioRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario: str = Field(min_length=1, max_length=20)


class GuiState:
    """Everything the request handlers share."""

    def __init__(
        self, config: ClawOpsConfig, store: StateStore, *, demo: DemoFeed | None,
        poll: bool, llm: bool, token: str,
    ) -> None:
        self.config = config
        self.store = store
        self.demo = demo
        self.poll_enabled = poll
        self.llm = llm and demo is None
        self.token = token
        self.engine = None if demo else CollectorEngine(config, store)
        self.started = time.time()
        self.poll_lock = threading.Lock()
        self.stop = threading.Event()
        self.thread: threading.Thread | None = None
        self.llm_calls = 0
        self.last_poll: dict[str, Any] = {"ts": None, "ok": None, "error": None, "ms": None}

    @property
    def interval(self) -> float:
        return self.demo.tick_seconds if self.demo else float(self.config.poll_interval_seconds)

    def poll_once(self) -> dict[str, Any]:
        """One poll cycle. Skips (never queues) if another is already running."""
        if not self.poll_lock.acquire(blocking=False):
            return {"skipped": True}
        began = time.monotonic()
        result: dict[str, Any] = {"skipped": False, "snapshots": 0, "incidents": 0, "llm_calls": 0}
        try:
            if self.demo:
                result["snapshots"] = self.demo.tick()
            else:
                report = self.engine.poll_once(enable_llm_triage=self.llm)
                self.llm_calls += report.llm_calls_made
                result.update(snapshots=len(report.snapshots), incidents=report.incidents_created,
                              llm_calls=report.llm_calls_made)
                self.store.prune_old_records()
            result["error"] = None
        except Exception as exc:  # never leak adapter text; the type is enough to debug
            result["error"] = f"Poll failed ({type(exc).__name__}). See the collector log."
        finally:
            ms = int((time.monotonic() - began) * 1000)
            result["ms"] = ms
            self.last_poll = {"ts": time.time(), "ok": result["error"] is None,
                              "error": result["error"], "ms": ms}
            self.poll_lock.release()
        return result

    def _loop(self) -> None:
        while not self.stop.wait(self.interval):
            self.poll_once()

    def start(self) -> None:
        if self.poll_enabled and self.thread is None:
            self.thread = threading.Thread(target=self._loop, name="clawops-gui-poll", daemon=True)
            self.thread.start()

    def shutdown(self) -> None:
        self.stop.set()
        if self.thread is not None:
            self.thread.join(timeout=3)


# ---------------------------------------------------------------------------
# payload builders
# ---------------------------------------------------------------------------

def _node_summary(config: ClawOpsConfig, row: dict, health: str, faults: list[str]) -> str:
    if health == "stale":
        return "Refresh readings"
    if row["payload"].get("injection_detected"):
        return "Security alert · inspect locally"
    if health == "unknown":
        return _missing_evidence(row) or "No verified reading"
    if faults:
        return " · ".join(faults)
    shown = _readings(row)[:2]
    return " · ".join(shown) if shown else clean(config, row["summary"], 100)


def _chart_metrics(row_metrics: dict) -> dict[str, float]:
    return {k: v for k, v in row_metrics.items()
            if k in CHART_METRICS and _number(v, CHART_METRICS[k])}


def build_overview(state: GuiState) -> dict[str, Any]:
    config, store = state.config, state.store
    fleet = Fleet.read(config, store)
    rows = store.latest_snapshots()
    recent = store.snapshot_history(since=fleet.now - 900, limit=6000)
    sparks: dict[str, list[float]] = {}
    for item in recent:
        m = item["metrics"]
        for key in ("cpu_pct", "max_temp_c", "disk_root_pct", "battery_charge_pct"):
            if _number(m.get(key), CHART_METRICS[key]):
                sparks.setdefault(item["target_id"], []).append(float(m[key]))
                break
    nodes = []
    counts = {k: 0 for k in HEALTH_ORDER}
    counts.update(stale=0, security=0)
    for n, row in enumerate(fleet.rows, 1):
        health = _health(config, fleet, row)
        faults = _faults(row)
        metrics = _metrics(row)
        source = metrics.get("transport") if row["source"] == "idrac" and metrics.get("transport") in (
            "redfish", "ipmi") else row["source"]
        updates = _count(row["payload"].get("pending_updates"))
        reviewable = row["source"] in ("proxmox", "workstation", "node_agent")
        key = {"stale": "unknown", "security alert": "critical", "offline": "critical"}.get(health, health)
        counts[key if key in counts else "unknown"] += 1
        if health == "stale":
            counts["stale"] += 1
        if health == "security alert":
            counts["security"] += 1
        nodes.append({
            "n": n,
            "id": clean(config, row["target_id"], 80),
            "source": clean(config, source, 24),
            "health": health,
            "maintenance": _node_reason(config, fleet, row),
            "summary": clean(config, _node_summary(config, row, health, faults), 140),
            "faults": [clean(config, f, 80) for f in faults],
            "readings": [clean(config, r, 60) for r in _readings(row)],
            "metrics": _chart_metrics(metrics),
            "age_s": max(0, int(fleet.now - row["ts"])),
            "updates": updates if reviewable and health in ("healthy", "degraded", "critical") else None,
            "injection": bool(row["payload"].get("injection_detected")),
            "spark": sparks.get(row["target_id"], [])[-40:],
        })
    ups = next((r for r in rows if r["source"] == "ups"), None)
    ups_metrics = _metrics(ups) if ups else {}
    site = {
        "wan": fleet.wan, "power": fleet.power, "battery": fleet.battery, "holds": fleet.holds(),
        "battery_pct": ups_metrics.get("battery_charge_pct")
        if _number(ups_metrics.get("battery_charge_pct"), 100) else None,
        "runtime_min": int(ups_metrics["battery_runtime_s"] // 60)
        if _number(ups_metrics.get("battery_runtime_s"), 10**7) else None,
    }
    incidents = []
    for inc in store.recent_incidents(limit=30):
        brief = (inc.get("triage") or {}).get("root_cause_hypothesis") or inc["summary"]
        incidents.append({
            "id": inc["id"], "ts": inc["ts"], "target": clean(config, inc["target_id"], 80),
            "severity": clean(config, inc["severity"], 12), "category": clean(config, inc["category"], 20),
            "brief": "Injection flagged · content withheld" if inc["injection_detected"]
            else clean(config, brief, 200),
            "injection": inc["injection_detected"], "resolved": inc["resolved"],
        })
    deployments = [{
        "ts": d["ts"], "target": clean(config, d["target_id"], 80),
        "from": clean(config, d["from_version"], 24), "to": clean(config, d["to_version"], 24),
        "state": clean(config, d["state"], 20), "reason": clean(config, d["reason"], 160),
    } for d in store.recent_deployments(limit=20)]
    return {
        "now": fleet.now,
        "mode": "demo" if state.demo else config.mode,
        "demo": state.demo is not None,
        "scenario": state.demo.scenario if state.demo else None,
        "poll_interval": state.interval,
        "polling": state.poll_enabled,
        "llm_calls": state.llm_calls,
        "last_poll": state.last_poll,
        "site": site,
        "counts": counts,
        "nodes": nodes,
        "incidents": incidents,
        "decisions": recent_decisions(store, 20),
        "deployments": deployments,
    }


def _downsample(rows: list[dict], start: float, end: float, points: int) -> list[dict]:
    width = max((end - start) / points, 1e-6)
    keep: dict[int, dict] = {}
    for row in rows:
        keep[int((row["ts"] - start) // width)] = row
    return [keep[k] for k in sorted(keep)]


def build_history(state: GuiState, target: str, minutes: int, points: int) -> dict[str, Any]:
    end = time.time()
    start = end - minutes * 60
    rows = state.store.snapshot_history(since=start, target_id=target, limit=100000)
    if not rows:
        known = {r["target_id"] for r in state.store.latest_snapshots()}
        if target not in known:
            raise HTTPException(404, "Unknown target.")
    rows = _downsample(rows, start, end, points)
    names = sorted({k for r in rows for k, v in r["metrics"].items()
                    if k in CHART_METRICS and _number(v, CHART_METRICS[k])})
    series = {name: [r["metrics"].get(name) if _number(r["metrics"].get(name), CHART_METRICS[name])
                     else None for r in rows] for name in names}
    return {
        "target": clean(state.config, target, 80), "start": start, "end": end,
        "t": [r["ts"] for r in rows],
        "status": [r["status"] if r["status"] in HEALTH_ORDER else "unknown" for r in rows],
        "series": series,
    }


def build_trend(state: GuiState, minutes: int, buckets: int) -> dict[str, Any]:
    """Fleet-wide status counts and average load per time bucket."""
    end = time.time()
    start = end - minutes * 60
    rows = state.store.snapshot_history(since=start, limit=200000)
    width = max((end - start) / buckets, 1e-6)
    latest: dict[int, dict[str, dict]] = {}
    for row in rows:
        latest.setdefault(int((row["ts"] - start) // width), {})[row["target_id"]] = row
    out = []
    for b in sorted(latest):
        entry = {"t": start + (b + 0.5) * width, **{k: 0 for k in HEALTH_ORDER}}
        cpu: list[float] = []
        mem: list[float] = []
        for row in latest[b].values():
            status = row["status"] if row["status"] in HEALTH_ORDER else "unknown"
            entry[status] += 1
            if _number(row["metrics"].get("cpu_pct"), 100):
                cpu.append(row["metrics"]["cpu_pct"])
            if _number(row["metrics"].get("mem_pct"), 100):
                mem.append(row["metrics"]["mem_pct"])
        entry["cpu"] = round(sum(cpu) / len(cpu), 1) if cpu else None
        entry["mem"] = round(sum(mem) / len(mem), 1) if mem else None
        out.append(entry)
    return {"start": start, "end": end, "points": out}


# ---------------------------------------------------------------------------
# application
# ---------------------------------------------------------------------------

def create_app(
    config: ClawOpsConfig,
    store: StateStore,
    *,
    demo: DemoFeed | None = None,
    poll: bool = True,
    llm: bool = False,
    token: str | None = None,
    scanner: Any = None,
) -> FastAPI:
    state = GuiState(config, store, demo=demo, poll=poll, llm=llm, token=token or secrets.token_urlsafe(24))

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        state.start()
        yield
        state.shutdown()

    app = FastAPI(title="ClawCenterOPS", version=__version__, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.gui = state

    csp = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
           "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if _host_name(request.headers.get("host", "")) not in ALLOWED_HOSTS:
            return PlainTextResponse("Forbidden host", status_code=403)
        if request.url.path.startswith("/api/"):
            supplied = request.headers.get("x-clawops-token", "")
            if not hmac.compare_digest(supplied.encode(), state.token.encode()):
                return JSONResponse({"detail": "Missing or invalid token."}, status_code=401)
            if request.method != "GET":
                origin = request.headers.get("origin")
                if origin is not None:
                    scheme, _, rest = origin.partition("://")
                    if scheme != "http" or _host_name(rest) not in ALLOWED_HOSTS:
                        return JSONResponse({"detail": "Cross-origin request refused."}, status_code=403)
                if not request.headers.get("content-type", "").startswith("application/json"):
                    return JSONResponse({"detail": "JSON body required."}, status_code=415)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = csp
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    page = (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html = page.replace("__TOKEN__", state.token).replace("__VERSION__", __version__)
        return HTMLResponse(html)

    @app.get("/static/{name}")
    def static(name: str) -> FileResponse:
        if name not in STATIC_FILES:
            raise HTTPException(404)
        return FileResponse(STATIC_DIR / name, media_type=STATIC_FILES[name])

    @app.get("/favicon.ico")
    def favicon() -> FileResponse:
        return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        return build_overview(state)

    @app.get("/api/history")
    def history(target: str, minutes: int = 15, points: int = 90) -> dict[str, Any]:
        if minutes not in RANGES_MINUTES:
            raise HTTPException(400, f"minutes must be one of {sorted(RANGES_MINUTES)}")
        if not 10 <= points <= 300 or len(target) > 120:
            raise HTTPException(400, "points must be 10-300.")
        return build_history(state, target, minutes, points)

    @app.get("/api/trend")
    def trend(minutes: int = 15, buckets: int = 60) -> dict[str, Any]:
        if minutes not in RANGES_MINUTES:
            raise HTTPException(400, f"minutes must be one of {sorted(RANGES_MINUTES)}")
        if not 10 <= buckets <= 200:
            raise HTTPException(400, "buckets must be 10-200.")
        return build_trend(state, minutes, buckets)

    @app.get("/api/system")
    def system() -> dict[str, Any]:
        return {
            "version": __version__, "mode": "demo" if state.demo else config.mode,
            "uptime_s": int(time.time() - state.started), "poll_interval": state.interval,
            "polling": state.poll_enabled, "llm": state.llm, "help": HELP,
            "tools": {name: shutil.which(name) is not None for name in ("podman", "openshell", "ollama")},
            "scenarios": state.demo.scenario_options() if state.demo else [],
        }

    @app.post("/api/poll")
    def poll_now() -> dict[str, Any]:
        return state.poll_once()

    @app.post("/api/ask")
    def ask(body: AskRequest) -> dict[str, Any]:
        fleet = Fleet.read(config, store)
        try:
            result = answer(config, store, fleet, body.request)
        except ValueError as exc:
            raise HTTPException(400, clean(config, exc, 240)) from exc
        return {
            "title": clean(config, result["title"], 80),
            "verdict": result.get("verdict"),
            "lines": [clean(config, x, 200) for x in result["lines"]],
            "details": [clean(config, x, 200) for x in result.get("details", [])],
            "groups": {clean(config, k, 24): [int(i) for i in v] for k, v in result.get("groups", {}).items()},
            "executed": False,
        }

    @app.post("/api/gate")
    def gate(body: GateRequest) -> dict[str, Any]:
        verdict = CommandSafetyGate(config.ollama).evaluate(
            body.command, scope=body.scope,
            allowed_targets=[t for t in body.allow_targets if t.strip()] or None,
            wan_primary_healthy=not body.wan2, ups_on_battery=body.ups_battery,
            enable_llm=body.use_llm and state.demo is None,
        )
        # Same rule as the CLI: never persist operator text, scope or model prose.
        store.record_action("operator", "gate", verdict.verdict, {"stage": verdict.stage})
        return {
            "verdict": verdict.verdict, "stage": verdict.stage,
            "reason": clean(config, verdict.reason, 300), "model": clean(config, verdict.model, 60),
            "matched_rules": [clean(config, r, 60) for r in verdict.matched_rules],
            "requires_human_approval": verdict.requires_human_approval,
            "llm_used": body.use_llm and state.demo is None,
            "executed": False,
        }

    @app.post("/api/demo/scenario")
    def scenario(body: ScenarioRequest) -> dict[str, Any]:
        if state.demo is None:
            raise HTTPException(404, "Not in demo mode.")
        try:
            state.demo.set_scenario(body.scenario)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"scenario": state.demo.scenario}

    from clawops.gui.setup_routes import register as register_setup
    register_setup(app, config, demo=state.demo is not None, scanner=scanner)
    return app
