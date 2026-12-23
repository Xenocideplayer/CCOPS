"""Deterministic Port & VLAN Policy Gate + In-Memory Mock Switch/Firewall Controller.

Provides a fail-closed, least-privilege policy engine for evaluating and simulating
homelab VLAN segmentation and port/firewall rules (e.g., UniFi / OPNsense / switch ports)
without touching live production networking hardware.

Security invariants (hard deterministic floor):
1. Management / BMC / Hypervisor VLANs (e.g. `mgmt`, `idrac`, `proxmox`, `bmc`) are NEVER
   reachable from untrusted zones (`wan`, `iot`, `guest`, `cameras`, `dmz`).
2. Sensitive infrastructure & database ports (SSH 22, PostgreSQL 5432, MySQL 3306, Redis 6379,
   Proxmox 8006, IPMI 623, SMB 445, NUT 3493, Docker API 2375, ClawOps node 18445) are NEVER opened
   from an untrusted zone, nor from any zone towards `wan`. No exception lifts this.
3. Wildcard `any -> any` or port-range `1-65535` allow rules are refused fail-closed.
4. `wan` / `iot` / `guest` -> `lan` is denied unless the rule carries a documented `exception_reason`.
5. An action or protocol outside the known lists is refused, never interpreted.
6. Every simulated change supports `dry_run=True` (default), audit logging, and atomic rollback
   to the pre-change snapshot.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Literal

from clawops.discovery import plain

ZoneTrust = Literal["wan", "guest", "iot", "dmz", "apps", "data", "lan", "mgmt"]

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")

# Ports that must NEVER be opened from WAN or untrusted zones (IoT/Guest)
SENSITIVE_INTERNAL_PORTS: frozenset[int] = frozenset(
    {
        22,     # SSH
        23,     # Telnet
        139,    # NetBIOS/SMB
        445,    # SMB
        623,    # IPMI RMCP
        2049,   # NFS
        2375,   # Docker API
        2376,   # Docker API (TLS)
        3306,   # MySQL/MariaDB
        3389,   # RDP
        3493,   # NUT UPS
        5432,   # PostgreSQL
        5900,   # VNC
        6379,   # Redis
        8006,   # Proxmox VE API/UI
        9200,   # Elasticsearch
        11211,  # memcached
        11434,  # Ollama local API
        18445,  # clawops-node edge daemon
        27017,  # MongoDB
    }
)

VALID_ZONES: frozenset[str] = frozenset({"wan", "guest", "iot", "dmz", "apps", "data", "lan", "mgmt"})
UNTRUSTED_ZONES: frozenset[str] = frozenset({"wan", "guest", "iot", "dmz"})
PRIVILEGED_ZONES: frozenset[str] = frozenset({"mgmt", "data"})
VALID_ACTIONS: frozenset[str] = frozenset({"allow", "deny", "drop", "reject"})
VALID_PROTOCOLS: frozenset[str] = frozenset({"tcp", "udp", "icmp", "any"})
MIN_EXCEPTION_REASON = 20


@dataclass
class VlanDefinition:
    vlan_id: int
    name: str
    zone: ZoneTrust
    subnet_label: str  # symbolic label (e.g. "vlan-20-apps") — no real private IPs needed

    def __post_init__(self) -> None:
        if self.zone not in VALID_ZONES:
            raise ValueError(f"Unknown VLAN zone {self.zone!r}; expected one of {sorted(VALID_ZONES)}")


@dataclass
class PortRuleProposal:
    rule_id: str
    source_vlan: str
    dest_vlan: str
    dest_service: str
    port: int
    protocol: Literal["tcp", "udp", "icmp", "any"] = "tcp"
    action: Literal["allow", "deny", "drop", "reject"] = "allow"
    purpose: str = ""
    exception_reason: str = ""  # why an untrusted zone may reach the LAN (never lifts the port or zone blocks)


def _normalized(value: object) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


@dataclass
class PolicyDecision:
    rule_id: str
    verdict: Literal["approved_for_human", "dangerous", "out_of_scope"]
    reasons: list[str] = field(default_factory=list)


class MockNetworkController:
    """In-memory mock UniFi/firewall VLAN & port manager with snapshot & rollback."""

    def __init__(self, vlans: list[VlanDefinition] | None = None) -> None:
        default_vlans = vlans or [
            VlanDefinition(1, "lan-trusted", "lan", "vlan-01-lan"),
            VlanDefinition(10, "mgmt-bmc", "mgmt", "vlan-10-mgmt"),
            VlanDefinition(20, "apps-ogp", "apps", "vlan-20-apps"),
            VlanDefinition(30, "data-db", "data", "vlan-30-data"),
            VlanDefinition(50, "guest-wifi", "guest", "vlan-50-guest"),
            VlanDefinition(99, "iot-cameras", "iot", "vlan-99-iot"),
            VlanDefinition(0, "wan-internet", "wan", "wan-uplink"),
        ]
        self.vlans: dict[str, VlanDefinition] = {v.name: v for v in default_vlans}
        self.active_rules: list[PortRuleProposal] = []
        self.audit_log: list[dict[str, object]] = []
        self._snapshots: list[list[PortRuleProposal]] = []

    def evaluate_rule(self, rule: PortRuleProposal) -> PolicyDecision:
        """Deterministically evaluate a proposed VLAN/port rule (fail-closed)."""
        reasons: list[str] = []
        if not _SAFE_ID_RE.match(rule.rule_id):
            reasons.append(f"Invalid rule_id {rule.rule_id!r}.")
        if not _SAFE_ID_RE.match(rule.dest_service):
            reasons.append(f"Invalid dest_service {rule.dest_service!r}.")
        action = _normalized(rule.action)
        if action not in VALID_ACTIONS:
            reasons.append(f"Unknown action {plain(rule.action, 32)!r}; expected one of {sorted(VALID_ACTIONS)}.")
        if _normalized(rule.protocol) not in VALID_PROTOCOLS:
            reasons.append(f"Unknown protocol {plain(rule.protocol, 32)!r}; expected one of {sorted(VALID_PROTOCOLS)}.")
        if not isinstance(rule.port, int) or not 1 <= rule.port <= 65535:
            reasons.append(f"Port {rule.port} out of valid 1..65535 range.")
        if rule.source_vlan not in self.vlans:
            reasons.append(f"Unknown source VLAN {rule.source_vlan!r}.")
        if rule.dest_vlan not in self.vlans:
            reasons.append(f"Unknown destination VLAN {rule.dest_vlan!r}.")
        if reasons:
            return PolicyDecision(rule_id=plain(rule.rule_id, 48), verdict="out_of_scope", reasons=reasons)

        src = self.vlans[rule.source_vlan]
        dst = self.vlans[rule.dest_vlan]
        if src.zone not in VALID_ZONES or dst.zone not in VALID_ZONES:
            return PolicyDecision(
                rule_id=plain(rule.rule_id, 48),
                verdict="out_of_scope",
                reasons=[f"Unrecognized VLAN zone(s): src={src.zone!r}, dst={dst.zone!r} (fail-closed)."],
            )

        if action == "allow":
            # Invariant 1: Untrusted zones (WAN, IoT, Guest) can NEVER reach Management or Data VLANs
            if src.zone in UNTRUSTED_ZONES and dst.zone in PRIVILEGED_ZONES:
                reasons.append(
                    f"Blocked lateral/external rule: untrusted zone '{src.zone}' ({src.name}) -> "
                    f"privileged zone '{dst.zone}' ({dst.name})."
                )
            # Invariant 2: Sensitive internal/DB/admin ports NEVER exposed to WAN, IoT, or Guest
            if src.zone in UNTRUSTED_ZONES and rule.port in SENSITIVE_INTERNAL_PORTS:
                reasons.append(
                    f"Blocked sensitive internal port {rule.port}/{rule.protocol} exposure from '{src.zone}' ({src.name})."
                )
            if dst.zone == "wan" and rule.port in SENSITIVE_INTERNAL_PORTS:
                reasons.append(f"Blocked sensitive internal port {rule.port}/{rule.protocol} towards WAN from '{src.zone}' ({src.name}).")
            # Untrusted zones reach the LAN only with a documented exception
            if src.zone in UNTRUSTED_ZONES and dst.zone == "lan" and len(rule.exception_reason.strip()) < MIN_EXCEPTION_REASON:
                reasons.append(
                    f"Blocked by default: '{src.zone}' ({src.name}) -> LAN ({dst.name}) needs a documented "
                    f"exception_reason (>= {MIN_EXCEPTION_REASON} chars)."
                )
            # Invariant 3: Apps VLAN cannot jump directly into Management/BMC/iDRAC VLAN
            if src.zone in ("apps", "dmz", "data") and dst.zone == "mgmt":
                reasons.append(
                    f"Blocked privilege escalation: '{src.zone}' ({src.name}) cannot open traffic into management VLAN ({dst.name})."
                )
            # Invariant 4: Require explicit human-readable purpose for every allow rule
            if len(rule.purpose.strip()) < 6:
                reasons.append("Every allow rule must declare a clear human-readable purpose (>= 6 chars).")

        if reasons:
            return PolicyDecision(rule_id=rule.rule_id, verdict="dangerous", reasons=reasons)
        return PolicyDecision(
            rule_id=rule.rule_id,
            verdict="approved_for_human",
            reasons=[f"Least-privilege rule {src.name} -> {dst.name}:{rule.port}/{rule.protocol} passed Stage-0 policy gate."],
        )

    def apply_rules(
        self,
        rules: list[PortRuleProposal],
        *,
        dry_run: bool = True,
        approved: bool = False,
    ) -> dict[str, object]:
        """Evaluate and optionally apply a batch of VLAN/port rules atomically (all-or-nothing)."""
        decisions = [self.evaluate_rule(r) for r in rules]
        blocked = [d for d in decisions if d.verdict != "approved_for_human"]
        if blocked:
            self.audit_log.append(
                {
                    "event": "vlan_port_rejected",
                    "dry_run": dry_run,
                    "blocked_count": len(blocked),
                    "blocked_ids": [d.rule_id for d in blocked],
                }
            )
            return {
                "applied": False,
                "dry_run": dry_run,
                "verdict": "rejected",
                "decisions": [d.__dict__ for d in decisions],
            }

        if dry_run or not approved:
            self.audit_log.append(
                {
                    "event": "vlan_port_planned",
                    "dry_run": True,
                    "rule_count": len(rules),
                }
            )
            return {
                "applied": False,
                "dry_run": True,
                "verdict": "ready_for_human_approval",
                "decisions": [d.__dict__ for d in decisions],
            }

        # Atomic snapshot before mutation so rollback is guaranteed
        self._snapshots.append(copy.deepcopy(self.active_rules))
        for rule in copy.deepcopy(rules):
            rule.action, rule.protocol = _normalized(rule.action), _normalized(rule.protocol)  # type: ignore[assignment]
            self.active_rules.append(rule)
        self.audit_log.append(
            {
                "event": "vlan_port_applied",
                "dry_run": False,
                "rule_count": len(rules),
                "total_active": len(self.active_rules),
            }
        )
        return {
            "applied": True,
            "dry_run": False,
            "verdict": "applied",
            "total_active": len(self.active_rules),
            "decisions": [d.__dict__ for d in decisions],
        }

    def rollback_last(self) -> bool:
        """Atomically roll back the most recent VLAN/port rule batch."""
        if not self._snapshots:
            return False
        self.active_rules = self._snapshots.pop()
        self.audit_log.append({"event": "vlan_port_rollback", "total_active": len(self.active_rules)})
        return True
