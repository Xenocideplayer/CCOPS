"""Tier-0 polling collector engine with zero-LLM idle path and selective Tier-1 triage."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import sqlite3
import threading
import time
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Callable

import httpx

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.adapters.headscale import HeadscaleAdapter
from clawops.adapters.idrac import IdracAdapter
from clawops.adapters.proxmox import ProxmoxAdapter
from clawops.adapters.storage_power import StorageAdapter, UpsAdapter
from clawops.adapters.unifi import UnifiAdapter, WanState
from clawops.adapters.workstation import WorkstationAdapter
from clawops.config import ClawOpsConfig
from clawops.generic import GenericAdapter
from clawops.osinfo.adapter import OsInfoAdapter
from clawops.probe.client import RemoteNodeAdapter
from clawops.safe_which import which as safe_which
from clawops.scrubber import redact_log_lines, redact_text, scrub_logs
from clawops.store import StateStore
from clawops.osinfo.textsafe import clean_text
from clawops.triage.worker import Tier1TriageWorker, TriageBrief

logger = logging.getLogger("clawops.collector")
_SANDBOX_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


@dataclass(slots=True)
class PollCycleReport:
    """Summary of one Tier-0 poll cycle."""

    snapshots: list[TargetHealth] = field(default_factory=list)
    incidents_created: int = 0
    llm_calls_made: int = 0
    injections_detected: int = 0
    triage_briefs: dict[str, TriageBrief] = field(default_factory=dict)
    lockdown_triggered: bool = False
    lockdown_reasons: list[str] = field(default_factory=list)


def _plain_markdown(text: str) -> str:
    """Show text from a device or a model as inert plain text in Discord: inside a code span there is no formatting,
    no mention and no link (a bare address is not turned into a clickable link either)."""
    return "`" + str(text).replace("`", "'").replace("\n", " ")[:400] + "`"


def _unused_escape(text: str) -> str:
    """Kept for reference: backslash-escape what Discord would treat as formatting or a link."""
    return re.sub(r"([\\`*_~|>\[\]()<@])", r"\\\1", text)


ALERT_COOLDOWN_S = 1800.0     # the same alert is posted again only after this long


POLL_DEADLINE_S = 60.0          # no single device may hold a whole poll cycle longer than this
MAX_PARALLEL_POLLS = 8
MAX_ABANDONED_POLLS = 24          # stuck polls we have given up on but cannot kill; more than this and new ones are not started
MAX_SCANNED_LOG_LINES = 200       # lines checked for instructions (storage keeps fewer)
MAX_METRIC_BYTES = 64 * 1024


def _clean_text(value: object, limit: int = 300) -> str:
    """Text from a device, made safe to store and print (see clawops.osinfo.textsafe)."""
    return clean_text(value, limit)


def _adapter_key(adapter: object) -> str:
    """Identity of one device for the in-flight guard: the adapter type plus everything in its configuration. Two targets
    that merely share a name (a Proxmox host and its BMC) are different devices and must both be polled."""
    target = getattr(adapter, "target", None)
    if target is None:
        return type(adapter).__name__                               # nothing better to tell them apart by
    try:
        detail = target.model_dump_json()           # type: ignore[union-attr]
    except Exception:
        detail = repr(getattr(target, "name", ""))
    return f"{type(adapter).__name__}:{hashlib.sha256(detail.encode('utf-8', 'replace')).hexdigest()[:16]}"


_MEASUREMENT = re.compile(r"\b(\d+)(?:\.\d+)?\s?(°?[CF]|%|W|V|A|Hz|rpm|RPM|ms|MB|GB|TB|MiB|GiB|KB|kB)(?![A-Za-z0-9])")


def _steady_text(summary: str) -> str:
    """The summary with each measurement reduced to its size class: `peak 90.1C` and `90.2C` are one alert, `86C` to `109C` is
    a new one, and digits that are part of a name (`PS1`, `PS2`) are kept, so two different faults are never merged."""
    return _MEASUREMENT.sub(lambda m: f"#{len(m.group(1))}{m.group(2)}", summary)


class _Run(threading.Thread):
    """One adapter poll on a daemon thread, so a device that never finishes cannot keep the program alive.

    It takes one of the parallel slots to start and gives it back when it ends or when the engine gives up on it, so a few
    stuck devices cannot starve the healthy ones of slots (`abandoned` runs are counted and capped separately)."""

    def __init__(self, fn: Callable[[], TargetHealth], slots: threading.BoundedSemaphore) -> None:
        super().__init__(daemon=True)
        self._fn, self._slots = fn, slots
        self.result: TargetHealth | None = None
        self.error: BaseException | None = None
        self.cancelled = False
        self.abandoned = False
        self.cycle = 0
        self._held = False
        self._lock = threading.Lock()

    def release(self) -> None:
        with self._lock:
            if self._held:
                self._held = False
                self._slots.release()

    def run(self) -> None:
        while not self.cancelled:
            if self._slots.acquire(timeout=0.2):
                with self._lock:
                    self._held = True
                break
        else:
            return                                # gave up waiting for a slot: never started
        try:
            self.result = self._fn()
        except BaseException as exc:          # noqa: BLE001 - handed to the caller
            self.error = exc
        finally:
            self.release()


class CollectorEngine:
    """Orchestrates Tier-0 polling, Tier-0 scrubbing, and selective Tier-1 CPU triage."""

    def __init__(
        self,
        config: ClawOpsConfig,
        store: StateStore,
        triage_worker: Tier1TriageWorker | None = None,
        lockdown_fn: Callable[[str], bool] | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.triage_worker = triage_worker or Tier1TriageWorker(config.ollama)
        self._lockdown_fn = lockdown_fn or self._default_openshell_lockdown
        self._lockdown_active = False
        self._last_alert: dict[str, tuple[str, float]] = {}      # target -> (state, when): one post per state per cooldown
        self._cycle = 0
        self._inflight: dict[str, _Run] = {}                    # a poll still running from an earlier cycle
        self._slots = threading.BoundedSemaphore(MAX_PARALLEL_POLLS)

    def _default_openshell_lockdown(self, reason: str) -> bool:
        """Hot-reload OpenShell sandbox to WAN2/UPS lockdown policy when configured (P1-1)."""
        sandbox = (self.config.ups.lockdown_sandbox or "").strip()
        if not sandbox or not _SANDBOX_NAME_RE.match(sandbox):
            return False
        policy_path = self.config.ups.lockdown_policy_path
        openshell_bin = safe_which("openshell")
        if not openshell_bin or not policy_path.exists():
            logger.warning("lockdown requested (%s) but openshell CLI or policy %s missing", reason, policy_path)
            return False
        try:
            proc = subprocess.run(
                [openshell_bin, "policy", "set", "--policy", str(policy_path), "--wait", sandbox],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0:
                logger.warning("OpenShell sandbox '%s' hot-reloaded to lockdown policy (%s)", sandbox, reason)
                return True
            logger.error("OpenShell lockdown failed (rc=%s): %s", proc.returncode, proc.stderr.strip()[:200])
            return False
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            logger.error("OpenShell lockdown error: %s", exc)
            return False

    def _build_adapters(
        self,
    ) -> list[
        ProxmoxAdapter
        | IdracAdapter
        | UnifiAdapter
        | HeadscaleAdapter
        | WorkstationAdapter
        | UpsAdapter
        | StorageAdapter
        | GenericAdapter
        | OsInfoAdapter
        | RemoteNodeAdapter
    ]:
        adapters: list[
            ProxmoxAdapter
            | IdracAdapter
            | UnifiAdapter
            | HeadscaleAdapter
            | WorkstationAdapter
            | UpsAdapter
            | StorageAdapter
            | GenericAdapter
            | OsInfoAdapter
            | RemoteNodeAdapter
        ] = []
        for pve in self.config.proxmox_targets:
            adapters.append(ProxmoxAdapter(pve, self.config))
        for idrac in self.config.idrac_targets:
            adapters.append(IdracAdapter(idrac))
        for generic in self.config.generic_targets:
            adapters.append(GenericAdapter(generic))
        if self.config.unifi is not None:
            adapters.append(UnifiAdapter(self.config.unifi))
        if self.config.headscale is not None:
            adapters.append(HeadscaleAdapter(self.config.headscale))
        if self.config.workstation.enabled:
            adapters.append(WorkstationAdapter(self.config.workstation))
        for remote in self.config.remote_nodes:
            adapters.append(RemoteNodeAdapter(remote))
        if self.config.os_info.enabled:
            adapters.append(OsInfoAdapter(self.config.os_info, informational=self.config.workstation.enabled))
        if self.config.ups.enabled:
            adapters.append(UpsAdapter(self.config.ups))
        if self.config.storage_probe.enabled:
            adapters.append(StorageAdapter(self.config.storage_probe))
        return adapters

    def _notify_discord_if_configured(self, target_id: str, brief: TriageBrief) -> None:
        webhook = os.environ.get(self.config.discord_webhook_env, "").strip()
        if not webhook or not brief.escalate_to_tier2:
            return
        if not webhook.startswith(
            ("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/")
        ):
            logger.warning("Refusing non-Discord webhook URL for %s notification", target_id)
            return
        cause, action = brief.root_cause_hypothesis, brief.recommended_action
        if brief.injection_detected:             # never repeat words an attacker may have steered (the GUI and TUI hide them too)
            cause = "This device's data contained text that looks like instructions to an AI. Its content is withheld."
            action = "Review the device and its logs locally before acting on anything they say."
        safe_cause, _ = redact_text(cause[:400], self.config.redaction)
        safe_action, _ = redact_text(action[:400], self.config.redaction)
        # Text that came from a device or a model is shown as plain text: no links, formatting or quoting tricks.
        safe_cause, safe_action = _plain_markdown(safe_cause), _plain_markdown(safe_action)
        target_id = _plain_markdown(str(target_id)[:80])
        badge = "SECURITY ALERT (PROMPT INJECTION)" if brief.injection_detected else f"{brief.severity.upper()} INCIDENT"
        content = (
            f"**[ClawOps {badge}]** `{target_id}` ({brief.category})\n"
            f"- Hypothesis: {safe_cause}\n"
            f"- Action: {safe_action}"
        )
        try:
            with httpx.Client(timeout=5.0, trust_env=False) as client:
                client.post(webhook, json={"content": content, "allowed_mentions": {"parse": []}})
        except Exception:
            pass

    @staticmethod
    def _safely(fn, **kw):
        """A locked or full database loses one reading, not the whole cycle (and with it monitoring)."""
        try:
            return fn(**kw)
        except (sqlite3.Error, OSError) as exc:
            logger.error("could not store a reading: %s", type(exc).__name__)
            return None

    def _redacted_facts(self, details: object) -> list[dict]:
        """Facts are stored like any other text: secrets removed first (a remote machine chooses these words)."""
        facts = details.get("facts", []) if isinstance(details, dict) else []
        out = []
        for f in facts if isinstance(facts, list) else []:
            if isinstance(f, dict):
                f = dict(f)
                for field in ("key", "label", "value"):
                    if isinstance(f.get(field), str):
                        f[field], _ = redact_text(_clean_text(f[field], 200), self.config.redaction)
                out.append(f)
        return out

    def _sanitize(self, health: TargetHealth) -> list[str]:
        """Bound and redact everything a device told us, in place. Returns the free text to check for instructions.
        Text is redacted BEFORE it is cut to size, so a secret straddling the cut is not left half-shown."""
        cfg = self.config.redaction
        health.target_id = _clean_text(health.target_id, 80).strip() or "unknown"
        health.source = _clean_text(health.source, 40) or "unknown"
        health.summary = redact_text(_clean_text(health.summary, 2000), cfg)[0][:1000]
        raw_logs = [_clean_text(x, 600) for x in list(health.logs)[:MAX_SCANNED_LOG_LINES]]
        health.logs = [text[:300] for text, _ in redact_log_lines(raw_logs[:40], cfg)]
        texts = [health.summary, *raw_logs]             # every line is checked, not only the ones that are kept
        metrics: dict = {}
        for key, value in list(health.metrics.items())[:100]:
            if isinstance(value, str):
                value = redact_text(_clean_text(value, 600), cfg)[0][:300]
                texts.append(value)
            elif isinstance(value, float) and not math.isfinite(value):
                value = None
            metrics[_clean_text(key, 80)] = value
        if len(json.dumps(metrics, default=str)) > MAX_METRIC_BYTES:
            metrics = {"truncated": True}
        health.metrics = metrics
        details = health.details if isinstance(health.details, dict) else {}
        facts = details.get("facts")
        for f in (facts if isinstance(facts, list) else [])[:100]:        # a remote machine chooses these words too
            if isinstance(f, dict):
                texts.extend(_clean_text(f[k], 200) for k in ("key", "label", "value") if isinstance(f.get(k), str))
        return texts

    def _poll_all(self, adapters: list) -> list[tuple[object, TargetHealth | None, BaseException | None]]:
        """Poll every adapter at the same time, each with a total deadline. One that stalls or drips bytes forever costs one
        deadline for everybody, is reported as unknown, and is not asked again while its earlier poll is still running. A
        run that is given up on gives its slot back, so stuck devices cannot starve healthy ones; the number of such
        abandoned runs is capped."""
        started = time.monotonic()
        self._cycle += 1
        self._inflight = {k: r for k, r in self._inflight.items() if r.is_alive()}
        runs: dict[int, _Run | BaseException | None] = {}
        for a in adapters:
            key = _adapter_key(a)
            earlier = self._inflight.get(key)
            if earlier is not None and earlier.is_alive() and earlier.cycle != self._cycle:
                runs[id(a)] = None
                continue
            if sum(1 for r in self._inflight.values() if r.abandoned) >= MAX_ABANDONED_POLLS:
                runs[id(a)] = TimeoutError("too many earlier polls of other devices are still stuck")
                continue
            run = _Run(a.poll, self._slots)
            run.cycle = self._cycle
            try:
                run.start()
            except RuntimeError as exc:              # the system will not give another thread
                runs[id(a)] = exc
                continue
            self._inflight[key] = run
            runs[id(a)] = run
        out = []
        for a in adapters:
            run = runs[id(a)]
            if run is None:
                out.append((a, None, TimeoutError("the previous poll of this device is still running")))
            elif isinstance(run, BaseException):
                out.append((a, None, run))
            else:
                run.join(max(0.05, POLL_DEADLINE_S - (time.monotonic() - started)))
                if run.is_alive():
                    run.cancelled, run.abandoned = True, True
                    run.release()
                    out.append((a, None, TimeoutError(f"no complete answer within {int(POLL_DEADLINE_S)} s")))
                else:
                    out.append((a, run.result, run.error))
        return out

    def poll_once(self, enable_llm_triage: bool = True) -> PollCycleReport:
        """Run one deterministic Tier-0 poll cycle across all configured targets."""
        report = PollCycleReport()
        before_calls = self.triage_worker.llm_call_count
        llm_ok = enable_llm_triage      # turned off for the rest of the cycle when the model fails once (hung Ollama)

        adapters = self._build_adapters()
        for adapter, polled, failure in self._poll_all(adapters):
            if failure is not None or polled is None:
                exc = failure or RuntimeError("no result")
                target_obj = getattr(adapter, "target", None)
                fallback_id = _clean_text(getattr(target_obj, "name", type(adapter).__name__), 80)
                logger.error("adapter poll failed for %s: %s: %s", fallback_id, type(exc).__name__,
                             redact_text(_clean_text(exc, 1000), self.config.redaction)[0])
                health = TargetHealth(
                    target_id=fallback_id,
                    source=type(adapter).__name__.lower().removesuffix("adapter") or "adapter",
                    status=HealthStatus.UNKNOWN,
                    summary=f"adapter poll error: {type(exc).__name__}: {_clean_text(exc, 300)}",
                )
            else:
                health = polled
            try:
                extra_text = self._sanitize(health)
            except Exception as exc:               # one device's odd reply never costs the rest of the cycle
                logger.error("could not sanitise a reading: %s", type(exc).__name__)
                continue
            scrubbed = scrub_logs(health.logs, self.config.redaction)
            extra = scrub_logs(extra_text, self.config.redaction)       # the summary and text readings can carry instructions too
            if extra.injection_detected:
                scrubbed.injection_detected = True
                scrubbed.injection_reasons = [*scrubbed.injection_reasons, *extra.injection_reasons]
            safe_summary = health.summary

            self._safely(
                self.store.record_snapshot,
                target_id=health.target_id,
                source=health.source,
                status=health.status.value,
                summary=safe_summary,
                payload={
                    "metrics": health.metrics,
                    "pending_updates": health.pending_updates,
                    "facts": self._redacted_facts(health.details),
                    "log_raw_count": scrubbed.raw_line_count,
                    "log_unique_count": scrubbed.unique_line_count,
                    "injection_detected": scrubbed.injection_detected,
                },
            )
            report.snapshots.append(health)

            # P1-1: Track UPS on-battery / WAN2 failover triggers for OpenShell policy lockdown
            if (
                health.source == "ups"
                and bool(health.metrics.get("on_battery"))
                and self.config.gating.defer_updates_on_ups_battery
            ):
                report.lockdown_reasons.append(f"ups:{health.target_id}:on_battery")
            elif (
                health.source == "unifi"
                and (health.metrics.get("wan_state") == WanState.BACKUP_FAILOVER.value
                     or health.metrics.get("backup_may_carry_traffic") is True)
                and self.config.gating.defer_updates_on_backup_wan
            ):
                failover = health.metrics.get("wan_state") == WanState.BACKUP_FAILOVER.value
                report.lockdown_reasons.append(
                    f"unifi:{health.target_id}:{'backup_failover' if failover else 'backup_unconfirmed'}")

            # ZERO-LLM IDLE PATH: skip Tier-1 completely when target is healthy and clean
            if health.status == HealthStatus.HEALTHY and not scrubbed.injection_detected:
                self._last_alert.pop(f"{health.source}:{health.target_id}", None)        # recovered: the next failure alerts again at once
                continue

            # Only escalate/triage on degraded/critical status or detected injection
            calls_then = self.triage_worker.llm_call_count
            brief = self.triage_worker.triage(
                health=health,
                scrubbed=scrubbed,
                enable_llm=llm_ok,
            )
            if llm_ok and self.triage_worker.llm_call_count > calls_then and not brief.used_llm:
                llm_ok = False
                logger.warning("the triage model did not answer; skipping it for the rest of this cycle")
            dedup_key = hashlib.sha256(
                f"{health.target_id}:{health.status.value}:{safe_summary}".encode("utf-8")
            ).hexdigest()[:12]
            self._safely(
                self.store.record_incident,
                target_id=health.target_id,
                severity=brief.severity,
                category=brief.category,
                dedup_key=dedup_key,
                summary=safe_summary,
                triage=brief.model_dump(),
                injection_detected=brief.injection_detected,
            )
            report.incidents_created += 1
            if brief.injection_detected:
                report.injections_detected += 1
            report.triage_briefs[health.target_id] = brief
            now = time.monotonic()
            # The state includes how serious it is and whether it escalates, so a worse brief is never swallowed by an
            # earlier milder one; a prompt-injection alert is never held back at all.
            # Digits are dropped from the summary so `peak 90.1C`, `90.2C`... is one alert, not a new one every poll.
            steady = hashlib.sha256(
                f"{health.target_id}:{health.status.value}:{_steady_text(safe_summary)}".encode("utf-8")
            ).hexdigest()[:12]
            state = f"{steady}|{brief.severity}|{brief.escalate_to_tier2}"
            alert_key = f"{health.source}:{health.target_id}"
            last = self._last_alert.get(alert_key)
            if brief.injection_detected or last is None or last[0] != state or now - last[1] > ALERT_COOLDOWN_S:
                if brief.escalate_to_tier2 or brief.injection_detected:       # only a post that was attempted starts a cooldown
                    self._last_alert[alert_key] = (state, now)
                self._notify_discord_if_configured(health.target_id, brief)

        if report.lockdown_reasons:
            if not self._lockdown_active:
                reason_str = ", ".join(report.lockdown_reasons)
                self._lockdown_active = self._lockdown_fn(reason_str)
            report.lockdown_triggered = True
        else:
            self._lockdown_active = False

        report.llm_calls_made = self.triage_worker.llm_call_count - before_calls
        return report
