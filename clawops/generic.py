"""Read-only health adapter for devices that have no dedicated adapter.

Covers NAS boxes, Raspberry Pis, routers, mini PCs, printers and any other
"non-standard" gear. Health is derived only from reachability: TCP connects and
unauthenticated HTTP(S) GETs. It never logs in, never sends credentials and
never changes anything on the device.
"""

from __future__ import annotations

import socket
import time
import threading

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


def _probe_http(probe: GenericProbeConfig, live: list | None = None) -> tuple[bool, float, str]:
    """`live` receives the open client so the caller can close it when it gives up on a device that drips bytes."""
    started = time.monotonic()
    try:
        # trust_env=False: a proxy named in the environment must not be asked about (or shown) a device on the local network.
        with httpx.Client(timeout=probe.timeout_s, verify=probe.verify_tls, follow_redirects=False,
                          trust_env=False) as client:
            if live is not None:
                live.append(client)
            # The answer is judged on the status line alone: the body is never read, so a compressed reply (a few hundred
            # bytes that expand to hundreds of megabytes) costs nothing, and none is asked for.
            with client.stream("GET", str(probe.url), headers={"Accept-Encoding": "identity"}) as resp:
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
        self._threads: dict[int, threading.Thread] = {}      # check number -> its thread, while an earlier poll left one running

    def _run(self, probe: GenericProbeConfig, live: list | None = None) -> tuple[bool, float, str]:
        return _probe_tcp(self.target.host, probe) if probe.kind == "tcp" else _probe_http(probe, live)

    def _run_all(self, probes: list[GenericProbeConfig]) -> list[tuple[bool, float, str]]:
        """Every probe on its own daemon thread with a total deadline: a device that drips bytes forever neither blocks the
        poll nor keeps the program from exiting (pool threads are joined at exit). A probe whose thread from an earlier poll
        is still running is not started again (threads would pile up), and a thread still running at the deadline has its
        connection closed so it ends."""
        slots: list[tuple[bool, float, str]] = [(False, 0.0, "no complete answer")] * len(probes)
        clients: dict[int, list] = {}
        started: dict[int, threading.Thread] = {}

        def work(i: int, probe: GenericProbeConfig) -> None:
            slots[i] = self._run(probe, clients.setdefault(i, []))

        for i, p in enumerate(probes):
            earlier = self._threads.get(i)
            if earlier is not None and earlier.is_alive():
                slots[i] = (False, 0.0, "the previous check is still running")
                continue
            clients[i] = []
            t = threading.Thread(target=work, args=(i, p), daemon=True)
            started[i] = t
            t.start()
        deadline = time.monotonic() + max(p.timeout_s for p in probes) + 2.0
        for t in started.values():
            t.join(max(0.05, deadline - time.monotonic()))
        for i, t in started.items():
            if t.is_alive():
                for c in clients.get(i, []):
                    try:
                        c.close()
                    except Exception:               # noqa: BLE001 - best effort: the thread also ends on its own
                        pass
                t.join(0.2)
            self._threads[i] = t
        return list(slots)

    def poll(self) -> TargetHealth:
        probes = self.target.probes
        results = self._run_all(probes)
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
