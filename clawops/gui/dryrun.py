"""Dry-run check of an approved request against the typed node agents.

What is checked comes only from data that was approved: the stored plan steps, or an approved command that is, as a whole,
one plain restart or install. Nothing is read out of a goal, a description or any other wording. Every step goes to the node
agent with exactly the step's target name, or is listed as not dry-run. `dry_run: true` is always sent, and the result is
called a dry-run only when the node itself says so.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

import httpx

from clawops.cleanup import validate_cleanup_actions
from clawops.config import ClawOpsConfig, RemoteNodeConfig
from clawops.fleetview import safe_text as clean
from clawops.plan_verifier import ExecutionPlan, PlanStep

MAX_CALLS = 40          # one check sends at most this many requests; the rest is listed, never dropped in silence
CLEANUP_MAX_AGE_DAYS = 7
_UNIT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")
_PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9+.-]{0,63}")        # the node agent's own grammar
_RESTART_CMD_RE = re.compile(r"(?:sudo )?systemctl restart ([A-Za-z0-9][A-Za-z0-9._@-]{0,63})")
_INSTALL_CMD_RE = re.compile(r"(?:sudo )?(?:(?:apt-get|apt|dnf) install(?: -y)?|apk add) ([a-z0-9][a-z0-9+.-]{0,63})")


@dataclass(frozen=True)
class Call:
    step: str
    action: str
    target: str
    endpoint: str
    payload: dict[str, Any]


def _skip(step: str, action: str, target: str, reason: str) -> dict[str, str]:
    return {"step": step, "action": action, "target": target, "reason": reason}


def _step_calls(st: PlanStep) -> tuple[list[Call], str]:
    """The calls for one step, or the reason it has none."""
    def call(endpoint: str, payload: dict[str, Any]) -> Call:
        return Call(st.step_id, st.action_type, st.target, f"/v1/maintenance/{endpoint}", {**payload, "dry_run": True})

    if st.action_type == "restart_service":
        if not st.service:
            return [], "the step does not name its service"
        if not _UNIT_RE.fullmatch(st.service) or ".." in st.service:
            return [], "the service name is not valid"
        return [call("restart", {"service": st.service})], ""
    if st.action_type == "install_package":
        if not st.packages:
            return [], "the step does not name a package"
        if not all(_PACKAGE_RE.fullmatch(p) for p in st.packages):
            return [], "a package name is not valid"
        return [call("install", {"package": p}) for p in dict.fromkeys(st.packages)], ""
    if st.action_type == "cleanup":
        try:
            actions = validate_cleanup_actions(st.cleanup_actions)
        except ValueError:
            return [], "the step does not name known cleanup actions"
        return [call("cleanup", {"actions": actions, "max_age_days": CLEANUP_MAX_AGE_DAYS})], ""
    return [], f"node agents have no dry-run for {st.action_type}"


def planned_calls(command: str, target: str, plan: ExecutionPlan | None) -> tuple[list[Call], list[dict[str, str]]]:
    """(calls, steps that cannot be dry-run) for an approved request."""
    calls: list[Call] = []
    skipped: list[dict[str, str]] = []
    if plan is not None:
        for st in plan.steps:
            found, why = _step_calls(st)
            calls += found
            if not found:
                skipped.append(_skip(st.step_id, st.action_type, st.target, why))
        return calls, skipped
    # The whole command must be the action. A command that merely contains one (`x && systemctl restart y`) is not dry-run.
    if (m := _RESTART_CMD_RE.fullmatch(command)) and ".." not in m.group(1):
        return [Call("command", "restart_service", target, "/v1/maintenance/restart", {"service": m.group(1), "dry_run": True})], []
    if m := _INSTALL_CMD_RE.fullmatch(command):
        return [Call("command", "install_package", target, "/v1/maintenance/install", {"package": m.group(1), "dry_run": True})], []
    return [], [_skip("command", "command", target, "node agents have no dry-run for this command")]


def _describe(call: Call) -> str:
    p = call.payload
    if "service" in p:
        return f"restart {p['service']}"
    if "package" in p:
        return f"install {p['package']}"
    return f"clean up {', '.join(p['actions'])} (older than {p['max_age_days']} days)"


def _why_not(node: RemoteNodeConfig | None) -> str:
    """Why nothing may be sent for this target ('' when it may)."""
    if node is None:
        return "no node agent for this target"
    if not (node.allow_insecure_maintenance or node.maintenance_channel_is_private()):
        return ("the connection to this node is not verified TLS, loopback or a tailnet address, so its token is not sent "
                "(set verify_tls, or allow_insecure_maintenance to accept the risk)")
    if not _token(node):
        return f"the token variable {node.maintenance_token_env or node.token_env} is not set"
    return ""


def _token(node: RemoteNodeConfig) -> str:
    return os.environ.get(node.maintenance_token_env or node.token_env, "").strip()


def _claims_change(data: dict[str, Any]) -> bool:
    """True when any part of the answer says something was done for real."""
    results = data.get("results")
    items = [r for r in results if isinstance(r, dict)] if isinstance(results, list) else []
    return (data.get("dry_run") is False or bool(data.get("restarted")) or bool(data.get("committed")) or bool(data.get("rolled_back"))
            or any(r.get("dry_run") is False or r.get("status") == "applied" or bool(r.get("reclaimed_bytes")) for r in items))


def _live_path_answer(status: int, data: dict[str, Any], said: str) -> bool:
    """True for an answer the node agent only gives after it tried the real action: a failed restart, or an install result
    without `dry_run`. An install that stopped before APPLY changed nothing (such as: no package manager)."""
    if data.get("dry_run") is True:
        return False
    if status >= 500 and said.lower().startswith("restart failed"):
        return True
    timeline = data.get("timeline")
    return ("committed" in data or "rolled_back" in data) and (not isinstance(timeline, list) or "APPLY" in timeline)


def _judge(call: Call, status: int, data: dict[str, Any]) -> tuple[str, str]:
    """(outcome, detail). Outcomes: confirmed, failed, unconfirmed, not_run, alert."""
    said = data.get("detail") or data.get("reason")
    said = said if isinstance(said, str) else ""
    says = f" (it says: {said})" if said else ""
    if _claims_change(data) or _live_path_answer(status, data, said):
        return "alert", f"the node says this was not a dry-run; it may have made a live change. {said}".strip()
    if status == 401:
        return "not_run", ("check did not run: HTTP 401, the node rejected the token for maintenance calls "
                           "(set maintenance_token_env on this remote node)")
    if 400 <= status < 500:
        return "not_run", f"check did not run: HTTP {status}{f' ({said})' if said else ''}"
    if status >= 500:           # it may have received the request and started on it
        return "unconfirmed", f"the node failed while handling the request: HTTP {status}{says}"
    if status != 200:
        return "unconfirmed", f"unexpected answer from the node: HTTP {status}{says}"
    if data.get("dry_run") is not True:
        return "unconfirmed", f"the node did not confirm that this was a dry-run{says}"
    if "actions" not in call.payload:
        return "confirmed", said or "dry-run confirmed"
    results = data.get("results")
    items = [r for r in results if isinstance(r, dict)] if isinstance(results, list) else []
    states = {str(r.get("action")): str(r.get("status")) for r in items}
    listed = ", ".join(f"{a} {states.get(a, 'not reported')}" for a in call.payload["actions"])
    if any(states.get(a) == "failed" for a in call.payload["actions"]):
        return "failed", f"dry-run found a problem: {listed}"
    if any(states.get(a) != "planned" for a in call.payload["actions"]):
        return "unconfirmed", f"the node did not report every action as planned: {listed}"
    return "confirmed", f"dry-run: {listed}"


def _send(node: RemoteNodeConfig, call: Call) -> tuple[int | None, str, str]:
    try:
        resp = httpx.post(
            f"{node.url.rstrip('/')}{call.endpoint}",
            headers={"Authorization": f"Bearer {_token(node)}", "Content-Type": "application/json"},
            json={**call.payload, "dry_run": True},         # whatever the payload says
            timeout=8.0,
            verify=node.verify_tls,
            follow_redirects=False,
            trust_env=False,
        )
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        return None, "not_run", f"check did not run: node unreachable ({type(exc).__name__})"
    except Exception as exc:  # noqa: BLE001 - never echo URLs or tokens
        return None, "unconfirmed", f"no usable answer from the node ({type(exc).__name__})"
    try:
        data = resp.json()
    except ValueError:
        data = {}
    outcome, detail = _judge(call, resp.status_code, data if isinstance(data, dict) else {})
    return resp.status_code, outcome, detail


def run(config: ClawOpsConfig, approval: dict[str, Any], plan: ExecutionPlan | None, *, demo: bool) -> dict[str, Any]:
    """Dry-run an approved request. `sent` counts the requests that went to a node."""
    calls, skipped = planned_calls(approval["command"], approval["target_id"], plan)
    nodes = {n.name: n for n in config.remote_nodes}
    done: list[dict[str, Any]] = []
    sent = 0
    alert = False
    for i, call in enumerate(calls):
        what = _describe(call)
        node = nodes.get(call.target)           # the exact name or nothing: a similar name is another machine
        if demo:
            done.append({"step": call.step, "target": call.target, "endpoint": call.endpoint, "http_status": None,
                         "dry_run": None, "outcome": "simulated", "detail": f"simulated: would ask to {what}"})
            continue
        why = ("not sent, because a node reported that it did not honour dry_run" if alert
               else f"not sent, one check sends at most {MAX_CALLS} requests" if i >= MAX_CALLS else _why_not(node))
        if why or node is None:
            skipped.append(_skip(call.step, call.action, call.target, f"{what}: {why}"))
            continue
        sent += 1
        status, outcome, detail = _send(node, call)
        alert = alert or outcome == "alert"
        done.append({"step": call.step, "target": call.target, "endpoint": call.endpoint, "http_status": status,
                     "dry_run": {"confirmed": True, "failed": True, "alert": False}.get(outcome), "outcome": outcome,
                     "detail": clean(config, f"{what}: {detail}", 240)})
    skipped = [{k: clean(config, v, 240) for k, v in s.items()} for s in skipped]
    count = {o: sum(1 for d in done if d["outcome"] == o) for o in ("confirmed", "failed", "unconfirmed", "not_run", "alert", "simulated")}
    if alert:
        status_word, report = "alert", ("WARNING: a node reported that it did not honour dry_run. It may have made a live change. "
                                        "Check that machine now.")
    elif demo and done:
        status_word, report = "simulated", f"Demo: {len(done)} action(s) simulated. No machine was contacted."
    elif not sent:
        status_word, report = "not_run", "The dry-run check did not run. No machine was contacted."
    elif count["confirmed"] == len(done) and not skipped:
        status_word, report = "confirmed", f"Dry-run confirmed by the node agents for all {len(done)} action(s). Nothing was changed."
    elif count["confirmed"] or count["failed"]:
        status_word, report = "partial", (f"Dry-run check incomplete: {count['confirmed']} action(s) confirmed as dry-run, "
                                          f"{count['failed']} found a problem, {count['unconfirmed']} unconfirmed, "
                                          f"{count['not_run']} did not run.")
    elif count["unconfirmed"]:
        status_word, report = "unconfirmed", "Unconfirmed: no node confirmed that it only did a dry-run."
    else:
        status_word, report = "not_run", "The dry-run check did not run."
    if skipped:
        report += f" {len(skipped)} item(s) were NOT dry-run."
    lines = [f"{d['target']}: {d['detail']}" for d in done] + [f"NOT dry-run: {s['step']} on {s['target']}: {s['reason']}" for s in skipped]
    return {
        "approval_id": approval["id"], "status": status_word, "summary": report, "report": " ".join([report, *lines]),
        "node_calls": done, "not_dry_run": skipped, "sent": sent, "confirmed": count["confirmed"] + count["failed"],
        # True only when every action was answered with dry_run exactly true.
        "dry_run": status_word == "confirmed",
        # None: a node did something, or did not say that it only did a dry-run. Only looking at that machine can tell.
        "executed": None if alert or count["unconfirmed"] else False,
    }
