"""Tier-0 read-only multi-vendor infrastructure, Headscale, storage/power, and workstation adapters."""

from clawops.adapters.base import HealthStatus, MutationRefusedError, TargetHealth
from clawops.adapters.headscale import HeadscaleAdapter
from clawops.adapters.idrac import (
    IdracAdapter,
    parse_ipmitool_chassis,
    parse_ipmitool_sdr,
    parse_ipmitool_sel,
)
from clawops.adapters.proxmox import ProxmoxAdapter
from clawops.adapters.storage_power import (
    parse_perccli_json,
    parse_smartctl_json,
    parse_upsc_output,
)
from clawops.adapters.unifi import UnifiAdapter, WanState
from clawops.adapters.workstation import WorkstationAdapter

__all__ = [
    "HeadscaleAdapter",
    "HealthStatus",
    "IdracAdapter",
    "MutationRefusedError",
    "ProxmoxAdapter",
    "TargetHealth",
    "UnifiAdapter",
    "WanState",
    "WorkstationAdapter",
    "parse_ipmitool_chassis",
    "parse_ipmitool_sdr",
    "parse_ipmitool_sel",
    "parse_perccli_json",
    "parse_smartctl_json",
    "parse_upsc_output",
]
