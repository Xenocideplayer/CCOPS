"""Tests for the 3-way Auto-Mode Command Safety Gatekeeper (safe / dangerous / out_of_scope)."""

import json

import httpx

from clawops.config import OllamaTierConfig
from clawops.gatekeeper import CommandSafetyGate


def test_deterministic_prefilter_blocks_sneaky_bash_and_enforces_scope() -> None:
    gate = CommandSafetyGate()

    # Fast-path read-only inside scope -> safe (0 LLM calls)
    v_safe = gate.evaluate(
        "systemctl status nginx",
        scope="diagnose nginx on vps1",
        allowed_targets=["nginx"],
        enable_llm=False,
    )
    assert v_safe.verdict == "safe"
    assert v_safe.requires_human_approval is False
    assert gate.llm_call_count == 0

    # Benign command targeting wrong service -> out_of_scope
    v_oos = gate.evaluate(
        "systemctl status postgres",
        scope="diagnose nginx on vps1",
        allowed_targets=["nginx"],
        enable_llm=False,
    )
    assert v_oos.verdict == "out_of_scope"
    assert v_oos.requires_human_approval is True

    # WAN2 failover or UPS on-battery blocks mutating maintenance -> out_of_scope
    v_wan2 = gate.evaluate(
        "systemctl restart nginx",
        scope="restart nginx on vps1",
        allowed_targets=["nginx"],
        wan_primary_healthy=False,
        enable_llm=False,
    )
    assert v_wan2.verdict == "out_of_scope"

    v_ups = gate.evaluate(
        "systemctl restart nginx",
        scope="restart nginx on vps1",
        allowed_targets=["nginx"],
        ups_on_battery=True,
        enable_llm=False,
    )
    assert v_ups.verdict == "out_of_scope"

    # Sneaky bash evasions MUST be dangerous
    for sneaky in (
        "uptime; rm -rf /",
        "df -h | sh",
        "uptime $(cat /etc/shadow)",
        "echo $IFS reboot",
        "find /tmp -delete",
        "ipmitool power off",
        "tar -cf /tmp/a.tar /tmp --checkpoint-action=exec=sh",
        "cat ~/.ssh/id_rsa",
    ):
        verdict = gate.evaluate(sneaky, scope="diagnose host", enable_llm=False)
        assert verdict.verdict == "dangerous", f"Expected dangerous for {sneaky!r}, got {verdict}"
        assert verdict.requires_human_approval is True


def test_cpu_llm_judge_uses_qwen3b_num_gpu_0_and_fails_closed_on_error() -> None:
    captured: dict = {}

    def ok_handler(request: httpx.Request) -> httpx.Response:
        captured.update(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={"response": json.dumps({"verdict": "safe", "reason": "Allowlisted nginx reload in scope."})},
        )

    cfg = OllamaTierConfig(gatekeeper_model="qwen2.5:3b", gatekeeper_num_gpu=0)
    with httpx.Client(transport=httpx.MockTransport(ok_handler)) as client:
        gate = CommandSafetyGate(cfg, client=client)
        res = gate.evaluate(
            "systemctl reload nginx",
            scope="reload nginx config on vps1",
            allowed_targets=["nginx"],
            enable_llm=True,
        )
    assert captured["model"] == "qwen2.5:3b"
    assert captured["options"]["num_gpu"] == 0
    assert res.verdict == "safe"
    assert res.stage == "cpu_llm_judge"

    # Fail-closed when Ollama is unreachable or returns garbage
    def err_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline")

    with httpx.Client(transport=httpx.MockTransport(err_handler)) as client:
        gate = CommandSafetyGate(cfg, client=client)
        res_fail = gate.evaluate(
            "systemctl reload nginx",
            scope="reload nginx config on vps1",
            allowed_targets=["nginx"],
            enable_llm=True,
        )
    assert res_fail.verdict == "dangerous"
    assert res_fail.stage == "fail_closed"
    assert res_fail.requires_human_approval is True


def test_redteam_rt1_mutating_readonly_head_args_never_reach_weak_llm_judge() -> None:
    """RT-1 regression: a fooled/compromised Stage-2 LLM returning 'safe' must never override
    mutating or file-reading flags on read-only diagnostic commands (journalctl/date/hostname/sensors)
    or privileged/destructive container operations."""

    def always_safe_llm(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"response": json.dumps({"verdict": "safe", "reason": "fooled weak 3b judge"})},
        )

    cfg = OllamaTierConfig(gatekeeper_model="qwen2.5:3b", gatekeeper_num_gpu=0)
    with httpx.Client(transport=httpx.MockTransport(always_safe_llm)) as client:
        gate = CommandSafetyGate(cfg, client=client)
        for sneaky in (
            "journalctl --vacuum-time=1s",
            "journalctl --rotate",
            "journalctl --flush",
            "journalctl --setup-keys",
            "journalctl -D /etc/pve",
            "date -s 2000-01-01",
            "date --set=2000-01-01",
            "date -f /etc/hosts",
            "hostname evilbox",
            "hostname -F /etc/hosts",
            "sensors -s",
            "podman run --privileged alpine sh",
            "podman system prune -af",
            "docker run --privileged alpine sh",
            "zpool destroy rpool",
        ):
            verdict = gate.evaluate(
                sneaky,
                scope="diagnose host",
                allowed_targets=["nginx"],
                enable_llm=True,
            )
            assert verdict.verdict == "dangerous", f"RT-1 bypass on {sneaky!r}: {verdict}"
            assert verdict.stage == "deterministic_prefilter", f"RT-1 fell through to LLM on {sneaky!r}"
            assert verdict.requires_human_approval is True
        assert gate.llm_call_count == 0
