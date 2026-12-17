"""Unified Dual-WAN-gated update & auto-rollback state machine."""

from __future__ import annotations

import time
from enum import Enum
from typing import Callable

from pydantic import BaseModel, Field

from clawops.adapters.base import MutationRefusedError
from clawops.adapters.proxmox import ProxmoxAdapter
from clawops.adapters.unifi import UnifiAdapter, WanState
from clawops.config import ClawOpsConfig
from clawops.store import StateStore


class UpdatePhase(str, Enum):
    PREFLIGHT = "PREFLIGHT"
    SNAPSHOT_STAGE = "SNAPSHOT_STAGE"
    APPLY = "APPLY"
    VERIFY = "VERIFY"
    COMMIT = "COMMIT"
    ROLLBACK = "ROLLBACK"
    DEFERRED = "DEFERRED"
    REFUSED = "REFUSED"


class UpdateOutcome(BaseModel):
    """Structured audit record for an update or rollback run."""

    target_id: str
    from_version: str
    to_version: str
    final_phase: UpdatePhase
    committed: bool = False
    rolled_back: bool = False
    deferred: bool = False
    reason: str
    snapshot_id: str | None = None
    timeline: list[str] = Field(default_factory=list)


class UpdateStateMachine:
    """Executes PREFLIGHT -> SNAPSHOT_STAGE -> APPLY -> VERIFY -> COMMIT / AUTO-ROLLBACK."""

    def __init__(
        self,
        config: ClawOpsConfig,
        store: StateStore,
        proxmox: ProxmoxAdapter,
        unifi: UnifiAdapter | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self.store = store
        self.proxmox = proxmox
        self.unifi = unifi
        self._sleep = sleep_fn

    def execute_canary_update(
        self,
        target_id: str,
        to_version: str,
        verify_seconds: float | None = None,
    ) -> UpdateOutcome:
        timeline: list[str] = [UpdatePhase.PREFLIGHT.value]

        # 1. PREFLIGHT: strict allowlist check
        if not self.config.is_mutable_allowed(target_id):
            reason = f"target '{target_id}' is not allowlisted for autonomous updates"
            self.store.record_action(
                target_id, "canary_update", "refused", {"to_version": to_version, "reason": reason}
            )
            return UpdateOutcome(
                target_id=target_id,
                from_version="unknown",
                to_version=to_version,
                final_phase=UpdatePhase.REFUSED,
                reason=reason,
                timeline=timeline + [UpdatePhase.REFUSED.value],
            )

        # 1b. PREFLIGHT: UniFi Dual-WAN gate
        if self.config.gating.defer_updates_on_backup_wan and self.unifi is not None:
            wan_state = self.unifi.current_wan_state()
            if wan_state != WanState.PRIMARY_HEALTHY:
                reason = (
                    f"deferred update to {to_version}: UniFi Dual-WAN is in '{wan_state.value}' "
                    f"(primary WAN1 required)"
                )
                self.store.record_action(
                    target_id,
                    "canary_update",
                    "deferred",
                    {"to_version": to_version, "wan_state": wan_state.value},
                )
                return UpdateOutcome(
                    target_id=target_id,
                    from_version="current",
                    to_version=to_version,
                    final_phase=UpdatePhase.DEFERRED,
                    deferred=True,
                    reason=reason,
                    timeline=timeline + [UpdatePhase.DEFERRED.value],
                )

        # 2. SNAPSHOT_STAGE
        timeline.append(UpdatePhase.SNAPSHOT_STAGE.value)
        try:
            snap = self.proxmox.snapshot_canary(mutable_target_id=target_id)
        except MutationRefusedError as exc:
            return UpdateOutcome(
                target_id=target_id,
                from_version="unknown",
                to_version=to_version,
                final_phase=UpdatePhase.REFUSED,
                reason=str(exc),
                timeline=timeline + [UpdatePhase.REFUSED.value],
            )

        from_version = str(snap.get("version", "v1"))
        snapshot_id = str(snap.get("snapshot_id", "snap-latest"))

        # 3. APPLY
        timeline.append(UpdatePhase.APPLY.value)
        self.proxmox.deploy_canary(version=to_version, mutable_target_id=target_id)

        # 4. VERIFY
        timeline.append(UpdatePhase.VERIFY.value)
        wait_s = (
            verify_seconds
            if verify_seconds is not None
            else self.config.gating.canary_verify_seconds
        )
        if wait_s > 0:
            self._sleep(min(wait_s, 0.25))
        healthy, health_body = self.proxmox.get_canary_health()

        if healthy:
            timeline.append(UpdatePhase.COMMIT.value)
            reason = f"verified healthy on {to_version}"
            self.store.record_deployment(target_id, from_version, to_version, "committed", reason)
            self.store.record_action(
                target_id,
                "canary_update",
                "committed",
                {"from": from_version, "to": to_version, "snapshot_id": snapshot_id},
            )
            return UpdateOutcome(
                target_id=target_id,
                from_version=from_version,
                to_version=to_version,
                final_phase=UpdatePhase.COMMIT,
                committed=True,
                reason=reason,
                snapshot_id=snapshot_id,
                timeline=timeline,
            )

        # 5. AUTO-ROLLBACK
        timeline.append(UpdatePhase.ROLLBACK.value)
        if self.config.gating.auto_rollback_on_verify_failure:
            rb_info = self.proxmox.rollback_canary(
                snapshot_id=snapshot_id, mutable_target_id=target_id
            )
            restored_ok, _ = self.proxmox.get_canary_health()
            restored_ver = str(rb_info.get("restored_version", from_version))
            reason = (
                f"verify failed on {to_version} ({health_body.get('error', 'unhealthy')}); "
                f"auto-rolled back to {restored_ver} (healthy={restored_ok})"
            )
            self.store.record_deployment(
                target_id, from_version, to_version, "rolled_back", reason
            )
            self.store.record_action(
                target_id,
                "canary_rollback",
                "restored" if restored_ok else "rollback_degraded",
                {
                    "from": to_version,
                    "restored_version": restored_ver,
                    "snapshot_id": snapshot_id,
                },
            )
            return UpdateOutcome(
                target_id=target_id,
                from_version=from_version,
                to_version=to_version,
                final_phase=UpdatePhase.ROLLBACK,
                rolled_back=True,
                reason=reason,
                snapshot_id=snapshot_id,
                timeline=timeline,
            )

        reason = f"verify failed on {to_version} and auto_rollback disabled"
        self.store.record_deployment(target_id, from_version, to_version, "failed", reason)
        return UpdateOutcome(
            target_id=target_id,
            from_version=from_version,
            to_version=to_version,
            final_phase=UpdatePhase.VERIFY,
            reason=reason,
            snapshot_id=snapshot_id,
            timeline=timeline,
        )
