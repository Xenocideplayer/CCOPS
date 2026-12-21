"""Tier-0 polling collector engine with zero-LLM idle path and selective Tier-1 triage."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import sqlite3
import time
import shutil
from concurrent.futures import ThreadPoolExecutor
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
from clawops.scrubber import redact_text, scrub_logs
from clawops.store import StateStore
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
        safe_cause, _ = redact_text(brief.root_cause_hypothesis[:400], self.config.redaction)
        safe_action, _ = redact_text(brief.recommended_action[:400], self.config.redaction)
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
                        f[field], _ = redact_text(f[field][:200], self.config.redaction)
                out.append(f)
        return out

    def poll_once(self, enable_llm_triage: bool = True) -> PollCycleReport:
        """Run one deterministic Tier-0 poll cycle across all configured targets."""
        report = PollCycleReport()
        before_calls = self.triage_worker.llm_call_count

        adapters = self._build_adapters()
        # Remote machines are asked at the same time, so a few black-holed ones cost one timeout, not one each.
        remote = [a for a in adapters if isinstance(a, RemoteNodeAdapter)]
        pool = ThreadPoolExecutor(max_workers=min(8, len(remote))) if remote else None
        pending = {id(a): pool.submit(a.poll) for a in remote} if pool else {}

        for adapter in adapters:
            try:
                health = pending[id(adapter)].result() if id(adapter) in pending else adapter.poll()
            except Exception as exc:
                target_obj = getattr(adapter, "target", None)
                fallback_id = str(getattr(target_obj, "name", type(adapter).__name__))
                logger.error("adapter poll failed for %s: %s: %s", fallback_id, type(exc).__name__,
                             redact_text(str(exc)[:1000], self.config.redaction)[0])
                health = TargetHealth(
                    target_id=fallback_id,
                    source=type(adapter).__name__.lower().removesuffix("adapter") or "adapter",
                    status=HealthStatus.UNKNOWN,
                    summary=f"adapter poll error: {type(exc).__name__}: {str(exc)[:300]}",
                )
            scrubbed = scrub_logs([str(x)[:300] for x in health.logs][:40], self.config.redaction)
            safe_summary, _ = redact_text(health.summary[:1000], self.config.redaction)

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
                and health.metrics.get("wan_state") == WanState.BACKUP_FAILOVER.value
                and self.config.gating.defer_updates_on_backup_wan
            ):
                report.lockdown_reasons.append(f"unifi:{health.target_id}:backup_failover")

            # ZERO-LLM IDLE PATH: skip Tier-1 completely when target is healthy and clean
            if health.status == HealthStatus.HEALTHY and not scrubbed.injection_detected:
                self._last_alert.pop(health.target_id, None)        # recovered: the next failure alerts again at once
                continue

            # Only escalate/triage on degraded/critical status or detected injection
            brief = self.triage_worker.triage(
                health=health,
                scrubbed=scrubbed,
                enable_llm=enable_llm_triage,
            )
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
            state = f"{dedup_key}|{brief.severity}|{brief.escalate_to_tier2}"
            last = self._last_alert.get(health.target_id)
            if brief.injection_detected or last is None or last[0] != state or now - last[1] > ALERT_COOLDOWN_S:
                if brief.escalate_to_tier2 or brief.injection_detected:       # only a post that was attempted starts a cooldown
                    self._last_alert[health.target_id] = (state, now)
                self._notify_discord_if_configured(health.target_id, brief)

        if report.lockdown_reasons:
            if not self._lockdown_active:
                reason_str = ", ".join(report.lockdown_reasons)
                self._lockdown_active = self._lockdown_fn(reason_str)
            report.lockdown_triggered = True
        else:
            self._lockdown_active = False

        report.llm_calls_made = self.triage_worker.llm_call_count - before_calls
        if pool:
            pool.shutdown(wait=False, cancel_futures=True)
        return report
