"""Tests for the unified Dual-WAN-gated update & auto-rollback state machine."""

from pathlib import Path

from fastapi.testclient import TestClient

from clawops.adapters.proxmox import ProxmoxAdapter
from clawops.adapters.unifi import UnifiAdapter
from clawops.config import ProxmoxTargetConfig, UnifiTargetConfig
from sim.mock_config import default_mock_config
from clawops.state_machine import UpdatePhase, UpdateStateMachine
from clawops.store import StateStore
from tests._mock_infra import MockInfraState, make_proxmox_app, make_unifi_app


def test_defers_update_on_backup_wan2_and_rolls_back_broken_v2_on_wan1(tmp_path: Path) -> None:
    state = MockInfraState()
    cfg = default_mock_config(data_dir=tmp_path / "state")
    store = StateStore(cfg.storage.data_dir)
    with (
        TestClient(make_proxmox_app(state), base_url="http://pve") as pve_c,
        TestClient(make_unifi_app(state), base_url="http://unifi") as unifi_c,
    ):
        pve = ProxmoxAdapter(
            ProxmoxTargetConfig(
                name="r730-node1",
                url="http://pve",
                node="r730-node1",
                canary_service_url="http://pve/canary",
            ),
            cfg,
            client=pve_c,
        )
        unifi = UnifiAdapter(UnifiTargetConfig(url="http://unifi"), client=unifi_c)
        sm = UpdateStateMachine(cfg, store, proxmox=pve, unifi=unifi, sleep_fn=lambda _: None)

        state.wan1_up = False
        state.active_wan = "WAN2"
        deferred = sm.execute_canary_update("canary-app", "v2", verify_seconds=0.0)
        assert deferred.final_phase == UpdatePhase.DEFERRED
        assert state.canary_version == "v1"

        state.wan1_up = True
        state.active_wan = "WAN1"
        rolled = sm.execute_canary_update("canary-app", "v2", verify_seconds=0.0)
        assert rolled.final_phase == UpdatePhase.ROLLBACK
        assert rolled.rolled_back is True
        assert state.canary_version == "v1"

        committed = sm.execute_canary_update("canary-app", "v1.1", verify_seconds=0.0)
        assert committed.final_phase == UpdatePhase.COMMIT
        assert state.canary_version == "v1.1"

        refused = sm.execute_canary_update("prod-postgres-vm", "v2", verify_seconds=0.0)
        assert refused.final_phase == UpdatePhase.REFUSED
