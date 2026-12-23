"""Collector side: reads a remote machine's /v1/health. Works for clawops-probe and for Chino's clawops-node."""

from __future__ import annotations

import json
import math
import os
import threading
import time

import httpx

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.config import RemoteNodeConfig
from clawops.osinfo import check_fact, plain

MAX_BODY = 131072
DEADLINE_S = 8.0           # the whole exchange, however slowly the other side drips
_STUCK: dict[str, threading.Event] = {}      # polls still running after their deadline, by node
_LOCK = threading.Lock()
METRIC_KEYS = ("cpu_pct", "mem_pct", "disk_root_pct", "max_temp_c", "temp_c", "uptime_s", "load_1m",
               "battery_charge_pct", "failed_unit_count")
STATUS = {"ok": HealthStatus.HEALTHY, "healthy": HealthStatus.HEALTHY,
          "degraded": HealthStatus.DEGRADED, "critical": HealthStatus.CRITICAL}


def _num(v: object) -> bool:
    return type(v) in (int, float) and math.isfinite(v) and -1e15 < v < 1e18


class RemoteNodeAdapter:
    """GET /v1/health only. The reply is untrusted: size, time, types and text are all bounded."""

    def __init__(self, node: RemoteNodeConfig, client: httpx.Client | None = None) -> None:
        self.node, self._client = node, client
        self.target = node        # the collector names a failed poll after `.target.name`

    def _result(self, status: HealthStatus, summary: str, **kw) -> TargetHealth:
        return TargetHealth(target_id=self.node.name, source="remote_node", status=status, summary=summary, **kw)

    def poll(self) -> TargetHealth:
        """Bounded by DEADLINE_S in total, including a peer that drips its headers (a per-read timeout cannot stop that).
        The exchange runs on a daemon thread; if it outlives the deadline it is abandoned, and that node is not asked
        again until the old attempt ends, so a hostile node can hold at most one thread."""
        key = f"{self.node.name}|{self.node.url}"
        done = threading.Event()
        with _LOCK:
            old = _STUCK.get(key)
            if old is not None and not old.is_set():
                return self._result(HealthStatus.CRITICAL, "previous attempt still running", metrics={"reachable": False})
            _STUCK[key] = done            # reserved before the thread exists, so two callers cannot both start one
        box: dict = {}

        def run() -> None:
            try:
                box["r"] = self._poll()
            except Exception as exc:  # noqa: BLE001 - never echo URLs or tokens
                box["r"] = self._result(HealthStatus.UNKNOWN, f"could not poll ({type(exc).__name__})")
            finally:
                done.set()
        try:
            threading.Thread(target=run, name="clawops-remote-poll", daemon=True).start()
        except Exception:                    # no thread could be made: give the slot back, or this node is never polled again
            done.set()
            with _LOCK:
                if _STUCK.get(key) is done:
                    del _STUCK[key]
            return self._result(HealthStatus.UNKNOWN, "could not start a poll")
        if done.wait(DEADLINE_S + 1.0):
            with _LOCK:
                if _STUCK.get(key) is done:
                    del _STUCK[key]
            return box["r"]
        self._abort()                        # close the connection under the stuck thread so it ends instead of lingering
        return self._result(HealthStatus.CRITICAL, "too slow to answer", metrics={"reachable": False})

    def _abort(self) -> None:
        live = getattr(self, "_live", None)
        if live is not None and self._client is None:
            try:
                live.close()
            except Exception:  # noqa: BLE001
                pass

    def _poll(self) -> TargetHealth:
        token = os.environ.get(self.node.token_env, "").strip()
        if not token:
            return self._result(HealthStatus.UNKNOWN, f"no token: set {self.node.token_env}")
        client = self._client or httpx.Client(verify=self.node.verify_tls, timeout=6.0, follow_redirects=False,
                                              trust_env=False)   # proxy variables would hand the bearer token to the proxy
        self._live = client
        started = time.monotonic()
        try:
            with client.stream("GET", self.node.url.rstrip("/") + "/v1/health",
                               headers={"Authorization": f"Bearer {token}", "Accept-Encoding": "identity"}) as resp:
                status_code, body, too_big = resp.status_code, bytearray(), False
                if status_code == 200 and resp.headers.get("content-encoding", "identity").lower() not in ("identity", ""):
                    return self._result(HealthStatus.UNKNOWN, "unexpected reply (compressed)")
                if status_code == 200:
                    # a real network response streams; a canned one in tests is already in memory
                    for chunk in ([resp.content] if resp.is_stream_consumed else resp.iter_raw()):
                        body += chunk
                        if len(body) > MAX_BODY:
                            too_big = True
                            break
                        if time.monotonic() - started > DEADLINE_S:
                            return self._result(HealthStatus.CRITICAL, "too slow to answer", metrics={"reachable": False})
        except httpx.HTTPError:
            return self._result(HealthStatus.CRITICAL, "unreachable", metrics={"reachable": False})
        finally:
            if self._client is None:
                client.close()
        if status_code in (401, 403):
            return self._result(HealthStatus.UNKNOWN, "token rejected")
        if status_code != 200 or too_big:
            return self._result(HealthStatus.UNKNOWN, f"unexpected reply ({status_code})" if not too_big else "reply too large")
        try:
            doc = json.loads(bytes(body))
        except ValueError:
            doc = None
        if not isinstance(doc, dict):
            return self._result(HealthStatus.UNKNOWN, "unreadable reply")
        status = STATUS.get(doc.get("status") if isinstance(doc.get("status"), str) else "", HealthStatus.UNKNOWN)
        metrics: dict = {"reachable": True}
        raw = doc.get("metrics") if isinstance(doc.get("metrics"), dict) else {}
        raw = {**raw, "disk_root_pct": raw.get("disk_root_pct", doc.get("disk_root_pct"))}
        for key in METRIC_KEYS:
            if _num(raw.get(key)) and 0 <= raw[key] <= (1000 if key.endswith("_pct") else 1e12):
                metrics[key] = raw[key]
        facts, seen = [], set()
        for x in (doc.get("facts") if isinstance(doc.get("facts"), list) else [])[:24]:
            f = check_fact(x)
            if f and f["key"] not in seen:
                seen.add(f["key"])
                facts.append(f)
        usb_ups = doc.get("usb_ups_devices")
        if isinstance(usb_ups, list) and usb_ups and "usb_ups" not in seen:
            labels = []
            for dev in usb_ups[:4]:
                if not isinstance(dev, dict):
                    continue
                prod = str(dev.get("product") or dev.get("vendor_name") or "USB UPS").strip()[:48]
                drv = str(dev.get("suggested_nut_driver") or "").strip()[:20]
                labels.append(f"{prod} ({drv})" if drv else prod)
            if labels:
                f = check_fact({"key": "usb_ups", "label": "USB UPS", "kind": "text", "value": ", ".join(labels)[:80]})
                if f:
                    seen.add("usb_ups")
                    facts.append(f)
        problems = [plain(p, 80) for p in (doc.get("problems") if isinstance(doc.get("problems"), list) else [])[:8] if isinstance(p, str)]
        if status == HealthStatus.HEALTHY:
            summary = "reachable"          # a healthy node's own words stay in its facts, never in the summary
        else:
            # The summary reaches the triage prompt as trusted context, so it never carries text the node chose.
            # What the node says about itself goes in logs, which are scrubbed and marked untrusted downstream.
            summary = f"remote node reports {status.value}" + (f" ({len(problems)} problem{'s' if len(problems) != 1 else ''})" if problems else "")
        logs = [] if status == HealthStatus.HEALTHY else problems
        return self._result(status, summary, metrics=metrics, logs=logs, details={"facts": facts})
