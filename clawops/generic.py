"""Read-only health adapter for devices that have no dedicated adapter.

Covers NAS boxes, Raspberry Pis, routers, mini PCs, printers and any other
"non-standard" gear. Health is derived only from reachability: TCP connects and
unauthenticated HTTP(S) GETs. It never logs in, never sends credentials and
never changes anything on the device.
"""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.config import GenericProbeConfig, GenericTargetConfig

MAX_BODY_BYTES = 4096


def _probe_tcp(host: str, probe: GenericProbeConfig) -> tuple[bool, float, str]:
    started = time.monotonic()
    try:
        with socket.create_connection((host, int(probe.port or 0)), timeout=probe.timeout_s):
            pass
        return True, (time.monotonic() - started) * 1000.0, ""
    except TimeoutError:
        return False, probe.timeout_s * 1000.0, f"tcp {probe.port} timed out"
    except ConnectionRefusedError:
        return False, (time.monotonic() - started) * 1000.0, f"tcp {probe.port} refused"
    except OSError as exc:
        return False, (time.monotonic() - started) * 1000.0, f"tcp {probe.port} {type(exc).__name__}"


def _probe_http(probe: GenericProbeConfig) -> tuple[bool, float, str]:
    started = time.monotonic()
    try:
        with httpx.Client(timeout=probe.timeout_s, verify=probe.verify_tls, follow_redirects=False) as client:
            with client.stream("GET", str(probe.url)) as resp:
                for _ in resp.iter_bytes(MAX_BODY_BYTES):
                    break  # read at most one small chunk, then stop
                elapsed = (time.monotonic() - started) * 1000.0
                # Any HTTP answer below 500 proves the service is up (login pages answer 401/403).
                if resp.status_code < 500:
                    return True, elapsed, ""
                return False, elapsed, f"http {resp.status_code}"
    except httpx.TimeoutException:
        return False, probe.timeout_s * 1000.0, "http timed out"
    except httpx.HTTPError as exc:
        return False, (time.monotonic() - started) * 1000.0, f"http {type(exc).__name__}"


class GenericAdapter:
    """Poll one GenericTargetConfig."""

    def __init__(self, target: GenericTargetConfig) -> None:
        self.target = target

    def _run(self, probe: GenericProbeConfig) -> tuple[bool, float, str]:
        return _probe_tcp(self.target.host, probe) if probe.kind == "tcp" else _probe_http(probe)

    def poll(self) -> TargetHealth:
        probes = self.target.probes
        with ThreadPoolExecutor(max_workers=len(probes)) as pool:
            results = list(pool.map(self._run, probes))
        total = len(results)
        ok = sum(1 for good, _, _ in results if good)
        req_total = sum(1 for p in probes if p.required)
        req_ok = sum(1 for p, (good, _, _) in zip(probes, results) if p.required and good)
        latencies = [ms for good, ms, _ in results if good]
        latency = round(max(latencies), 1) if latencies else None
        failures = [why for good, _, why in results if not good]

        if req_total and req_ok == 0:
            status, summary = HealthStatus.CRITICAL, f"unreachable: {failures[0] if failures else 'no answer'}"
        elif req_ok < req_total:
            status = HealthStatus.DEGRADED
            summary = f"{req_ok} of {req_total} required checks ok: {failures[0]}"
        elif latency is not None and latency > self.target.latency_warn_ms:
            status, summary = HealthStatus.DEGRADED, f"slow to answer ({latency:.0f} ms)"
        else:
            status = HealthStatus.HEALTHY
            summary = f"{ok} of {total} checks ok" + (f" · {latency:.0f} ms" if latency is not None else "")
        metrics: dict[str, float | int | str | bool] = {
            "reachable": ok > 0,
            "checks_ok": ok,
            "checks_total": total,
            "device_kind": self.target.kind,
        }
        if latency is not None:
            metrics["latency_ms"] = latency
        return TargetHealth(
            target_id=self.target.name,
            source="generic",
            status=status,
            summary=summary,
            metrics=metrics,
            logs=failures if status != HealthStatus.HEALTHY else [],
        )
