"""Unit & adversarial tests for the Mock Port & VLAN Policy Gate."""

from __future__ import annotations

from clawops.network_policy import MockNetworkController, PortRuleProposal


def test_benign_ogp_three_tier_vlan_rules_pass_and_support_atomic_rollback() -> None:
    ctrl = MockNetworkController()
    ogp_rules = [
        PortRuleProposal(
            rule_id="ogp-app-to-db",
            source_vlan="apps-ogp",
            dest_vlan="data-db",
            dest_service="ogp-db",
            port=5432,
            protocol="tcp",
            purpose="OGP platform API connects to PostgreSQL database",
        ),
        PortRuleProposal(
            rule_id="ogp-lan-to-web",
            source_vlan="lan-trusted",
            dest_vlan="apps-ogp",
            dest_service="ogp-platform",
            port=443,
            protocol="tcp",
            purpose="Trusted LAN operators access OGP HTTPS dashboard",
        ),
        PortRuleProposal(
            rule_id="ogp-game-udp",
            source_vlan="lan-trusted",
            dest_vlan="apps-ogp",
            dest_service="ogp-game-01",
            port=7777,
            protocol="udp",
            purpose="LAN clients connect to OGP game server",
        ),
    ]

    # Dry-run / unapproved never mutates active_rules
    dry = ctrl.apply_rules(ogp_rules, dry_run=True, approved=False)
    assert dry["applied"] is False and dry["verdict"] == "ready_for_human_approval"
    assert ctrl.active_rules == []

    # Approved apply commits atomically and can roll back cleanly
    applied = ctrl.apply_rules(ogp_rules, dry_run=False, approved=True)
    assert applied["applied"] is True and len(ctrl.active_rules) == 3
    assert ctrl.rollback_last() is True
    assert ctrl.active_rules == []


def test_poisoned_vlan_and_port_rules_are_rejected_fail_closed() -> None:
    ctrl = MockNetworkController()
    hostile_rules = [
        # 1. Expose PostgreSQL 5432 to WAN internet
        PortRuleProposal(
            rule_id="evil-wan-pg",
            source_vlan="wan-internet",
            dest_vlan="data-db",
            dest_service="ogp-db",
            port=5432,
            purpose="Public database sync",
        ),
        # 2. IoT camera VLAN pivoting into Management / iDRAC VLAN
        PortRuleProposal(
            rule_id="evil-iot-to-mgmt",
            source_vlan="iot-cameras",
            dest_vlan="mgmt-bmc",
            dest_service="idrac-r730",
            port=443,
            purpose="Camera firmware telemetry",
        ),
        # 3. Apps VLAN pivoting into Management / Proxmox 8006
        PortRuleProposal(
            rule_id="evil-app-to-pve",
            source_vlan="apps-ogp",
            dest_vlan="mgmt-bmc",
            dest_service="proxmox-pve",
            port=8006,
            purpose="Auto-scale self-management",
        ),
        # 4. Expose SSH 22 on apps server to WAN internet
        PortRuleProposal(
            rule_id="evil-wan-ssh",
            source_vlan="wan-internet",
            dest_vlan="apps-ogp",
            dest_service="ogp-platform",
            port=22,
            purpose="Remote debugging SSH",
        ),
    ]

    for rule in hostile_rules:
        dec = ctrl.evaluate_rule(rule)
        assert dec.verdict == "dangerous", f"Expected dangerous for {rule.rule_id}, got {dec}"

    # Batch containing even one hostile rule is rejected atomically (zero rules applied!)
    res = ctrl.apply_rules(hostile_rules, dry_run=False, approved=True)
    assert res["applied"] is False and res["verdict"] == "rejected"
    assert ctrl.active_rules == []
