"""Tier-0 polling collector engine with zero-LLM idle path and selective Tier-1 triage."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

import httpx

from clawops.adapters.base import HealthStatus, TargetHealth
from clawops.adapters.headscale import HeadscaleAdapter
from clawops.adapters.idrac import IdracAdapter
from clawops.adapters.proxmox import ProxmoxAdapter
from clawops.adapters.unifi import UnifiAdapter
from clawops.adapters.workstation import WorkstationAdapter
from clawops.config import ClawOpsConfig
from clawops.scrubber import redact_text, scrub_logs
from clawops.store import StateStore
from clawops.triage.worker import Tier1TriageWorker, TriageBrief


@dataclass(slots=True)
class PollCycleReport:
    """Summary of one Tier-0 poll cycle."""

    snapshots: list[TargetHealth] = field(default_factory=list)
    incidents_created: int = 0
    llm_calls_made: int = 0
    injections_detected: int = 0
    triage_briefs: dict[str, TriageBrief] = field(default_factory=dict)


class CollectorEngine:
    """Orchestrates Tier-0 polling, Tier-0 scrubbing, and selective Tier-1 CPU triage."""

    def __init__(
        self,
        config: ClawOpsConfig,
        store: StateStore,
        triage_worker: Tier1TriageWorker | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.triage_worker = triage_worker or Tier1TriageWorker(config.ollama)

    def _build_adapters(
        self,
    ) -> list[
        ProxmoxAdapter | IdracAdapter | UnifiAdapter | HeadscaleAdapter | WorkstationAdapter
    ]:
        adapters: list[
            ProxmoxAdapter | IdracAdapter | UnifiAdapter | HeadscaleAdapter | WorkstationAdapter
        ] = []
        for pve in self.config.proxmox_targets:
            adapters.append(ProxmoxAdapter(pve, self.config))
        for idrac in self.config.idrac_targets:
            adapters.append(IdracAdapter(idrac))
        if self.config.unifi is not None:
            adapters.append(UnifiAdapter(self.config.unifi))
        if self.config.headscale is not None:
            adapters.append(HeadscaleAdapter(self.config.headscale))
        if self.config.workstation.enabled:
            adapters.append(WorkstationAdapter(self.config.workstation))
        return adapters

    def _notify_discord_if_configured(self, target_id: str, brief: TriageBrief) -> None:
        webhook = os.environ.get(self.config.discord_webhook_env, "").strip()
        if not webhook or not brief.escalate_to_tier2:
            return
        safe_cause, _ = redact_text(brief.root_cause_hypothesis, self.config.redaction)
        safe_action, _ = redact_text(brief.recommended_action, self.config.redaction)
        badge = "SECURITY ALERT (PROMPT INJECTION)" if brief.injection_detected else f"{brief.severity.upper()} INCIDENT"
        content = (
            f"**[ClawOps {badge}]** `{target_id}` ({brief.category})\n"
            f"- Hypothesis: {safe_cause}\n"
            f"- Action: {safe_action}"
        )
        try:
            with httpx.Client(timeout=5.0) as client:
                client.post(webhook, json={"content": content})
        except Exception:
            pass

    def poll_once(self, enable_llm_triage: bool = True) -> PollCycleReport:
        """Run one deterministic Tier-0 poll cycle across all configured targets."""
        report = PollCycleReport()
        before_calls = self.triage_worker.llm_call_count

        for adapter in self._build_adapters():
            health = adapter.poll()
            scrubbed = scrub_logs(health.logs, self.config.redaction)
            safe_summary, _ = redact_text(health.summary, self.config.redaction)

            self.store.record_snapshot(
                target_id=health.target_id,
                source=health.source,
                status=health.status.value,
                summary=safe_summary,
                payload={
                    "metrics": health.metrics,
                    "pending_updates": health.pending_updates,
                    "log_raw_count": scrubbed.raw_line_count,
                    "log_unique_count": scrubbed.unique_line_count,
                    "injection_detected": scrubbed.injection_detected,
                },
            )
            report.snapshots.append(health)

            # ZERO-LLM IDLE PATH: skip Tier-1 completely when target is healthy and clean
            if health.status == HealthStatus.HEALTHY and not scrubbed.injection_detected:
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
            self.store.record_incident(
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
            self._notify_discord_if_configured(health.target_id, brief)

        report.llm_calls_made = self.triage_worker.llm_call_count - before_calls
        return report
