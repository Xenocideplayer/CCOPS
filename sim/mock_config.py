"""Development and test fixture only: a config that points at the local mock services in sim/homelab_sim.

The live software never uses this. It exists so tests can drive the real collector against fake servers.
"""

from __future__ import annotations

from pathlib import Path

from clawops.config import (
    ClawOpsConfig, IdracTargetConfig, ProxmoxTargetConfig, StorageConfig, UnifiTargetConfig, WorkstationTargetConfig,
)


def default_mock_config(data_dir: Path | None = None) -> ClawOpsConfig:
    """Return a ready-to-run config targeting local mock services + real workstation probe."""
    storage = StorageConfig(data_dir=data_dir) if data_dir else StorageConfig()
    return ClawOpsConfig(
        poll_interval_seconds=15,
        proxmox_targets=[
            ProxmoxTargetConfig(
                name="r730-node1",
                url="http://127.0.0.1:18006",
                node="r730-node1",
                canary_service_url="http://127.0.0.1:18006/canary",
            ),
            ProxmoxTargetConfig(
                name="r730-node2",
                url="http://127.0.0.1:18006",
                node="r730-node2",
            ),
        ],
        idrac_targets=[
            IdracTargetConfig(
                name="r730-node1-idrac",
                transport="redfish",
                vendor="dell",
                url="http://127.0.0.1:18443/r730-1",
            ),
            IdracTargetConfig(
                name="r730-node2-idrac",
                transport="redfish",
                vendor="dell",
                url="http://127.0.0.1:18443/r730-2",
            ),
        ],
        unifi=UnifiTargetConfig(name="unifi-udm", url="http://127.0.0.1:18444"),
        workstation=WorkstationTargetConfig(enabled=True, name="local-workstation"),
        storage=storage,
    )
