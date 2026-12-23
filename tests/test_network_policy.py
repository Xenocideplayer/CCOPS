"""Unit & adversarial tests for the Mock Port & VLAN Policy Gate."""

from __future__ import annotations

import pytest

from clawops.network_policy import MockNetworkController, PortRuleProposal, VlanDefinition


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


def _rule(src: str, dst: str, port: int, **kw) -> PortRuleProposal:
    return PortRuleProposal(rule_id="r1", source_vlan=src, dest_vlan=dst, dest_service="svc", port=port,
                            purpose="A clear purpose", **kw)


@pytest.mark.parametrize("action", ["ALLOW", " Allow ", "permit", "accept", "", None])
def test_action_spelling_never_bypasses_the_gate(action) -> None:
    ctrl = MockNetworkController()
    rule = _rule("wan-internet", "mgmt-bmc", 22, action=action)
    assert ctrl.evaluate_rule(rule).verdict != "approved_for_human"
    assert ctrl.apply_rules([rule], dry_run=False, approved=True)["applied"] is False
    assert ctrl.active_rules == []


def test_unknown_action_or_protocol_is_refused_and_known_ones_are_normalized() -> None:
    ctrl = MockNetworkController()
    for bad in ({"action": "permit"}, {"protocol": "sctp"}, {"protocol": ""}):
        dec = ctrl.evaluate_rule(_rule("lan-trusted", "apps-ogp", 443, **bad))
        assert dec.verdict == "out_of_scope" and "Unknown" in dec.reasons[0]
    for action in ("deny", "DROP", "reject"):
        assert ctrl.evaluate_rule(_rule("wan-internet", "mgmt-bmc", 22, action=action)).verdict == "approved_for_human"
    assert ctrl.apply_rules([_rule("lan-trusted", "apps-ogp", 443, action="Allow", protocol="TCP")],
                            dry_run=False, approved=True)["applied"] is True
    assert (ctrl.active_rules[0].action, ctrl.active_rules[0].protocol) == ("allow", "tcp")


def test_sensitive_ports_are_never_opened_to_wan_or_from_untrusted_zones() -> None:
    ctrl = MockNetworkController()
    ports = (22, 23, 139, 445, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017)
    reason = "Documented exception that must not lift the port block"
    for port in ports:
        for src in ("wan-internet", "iot-cameras", "guest-wifi"):
            for dst in ("lan-trusted", "data-db", "mgmt-bmc"):
                assert ctrl.evaluate_rule(_rule(src, dst, port, exception_reason=reason)).verdict == "dangerous"
        assert ctrl.evaluate_rule(_rule("data-db", "wan-internet", port)).verdict == "dangerous"
    assert ctrl.evaluate_rule(_rule("apps-ogp", "wan-internet", 443)).verdict == "approved_for_human"


@pytest.mark.parametrize("src", ["guest-wifi", "iot-cameras", "wan-internet"])
def test_untrusted_to_lan_needs_a_documented_exception(src: str) -> None:
    ctrl = MockNetworkController()
    assert ctrl.evaluate_rule(_rule(src, "lan-trusted", 443)).verdict == "dangerous"
    assert ctrl.evaluate_rule(_rule(src, "lan-trusted", 443, exception_reason="yes")).verdict == "dangerous"
    dec = ctrl.evaluate_rule(_rule(src, "lan-trusted", 443, exception_reason="Guests print through the lobby print server"))
    assert dec.verdict == "approved_for_human"


def test_unknown_zone_and_dmz_to_data_fail_closed() -> None:
    # Unknown/typo zone name must raise instead of silently failing open
    with pytest.raises(ValueError, match="Unknown VLAN zone"):
        VlanDefinition(vlan_id=88, name="typo-wan", zone="untrusted", subnet_label="vlan-88")  # type: ignore[arg-type]

    # DMZ is untrusted: cannot expose database port 5432 into data VLAN
    ctrl = MockNetworkController(
        vlans=[
            VlanDefinition(vlan_id=40, name="dmz-edge", zone="dmz", subnet_label="vlan-40-dmz"),
            VlanDefinition(vlan_id=30, name="data-db", zone="data", subnet_label="vlan-30-data"),
        ]
    )
    dec = ctrl.evaluate_rule(
        PortRuleProposal(
            rule_id="dmz-to-db",
            source_vlan="dmz-edge",
            dest_vlan="data-db",
            dest_service="postgres",
            port=5432,
            purpose="Direct DB query from DMZ",
        )
    )
    assert dec.verdict == "dangerous"
