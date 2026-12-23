"""Deterministic half of the Console's Plan & verify: what the operator literally asked for, a plan drafted from only that,
and a check that a model's draft does not swap it for something else.

A service or package is only ever one the operator wrote. If it cannot be identified, no plan is drafted.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from clawops.cleanup import DEFAULT_CLEANUP_ACTIONS
from clawops.config import ClawOpsConfig
from clawops.fleetview import safe_text as clean
from clawops.plan_verifier import ExecutionPlan, PackageCheckResult, PlanVerificationResult
from clawops.scrubber import detect_prompt_injection

_VERBS = {"install": "install", "reinstall": "install", "restart": "restart", "clean": "cleanup", "cleanup": "cleanup",
          "vacuum": "cleanup", "prune": "cleanup"}
# Changes no fallback plan can express: they are refused, never turned into something else.
_OTHER_CHANGES = frozenset("""upgrade update downgrade remove uninstall purge delete wipe stop start enable disable reboot shutdown
    configure deploy setup clone create migrate move add change set reset rollback reload kill format""".split())
_LOOK = frozenset("""fix repair solve resolve troubleshoot diagnose investigate audit inspect check why issue issues problem
    problems degraded critical error errors fail fails failed failing broken wrong""".split())
_END = frozenset("""on onto in into to at from for with via using if when because since after before so as then across over by
    that which is are but""".split())
_FILLER = frozenset("""the a an and or of my our this please now again also both latest package packages service services daemon
    server unit up safely""".split())
_NEGATED = re.compile(r"(?i)\b(?:do not|don['\u2019]?t|never|without|except|but not|not (?:re)?(?:install|start|clean))\b")
_CLEAN_WORDS = {"journal": "journal_vacuum", "journals": "journal_vacuum", "logs": "journal_vacuum", "log": "journal_vacuum",
                "cache": "pkg_cache", "caches": "pkg_cache", "pkg": "pkg_cache", "tmp": "tmp_prune", "temp": "tmp_prune",
                "temporary": "tmp_prune", "docker": "docker_dangling"}
_CLEAN_ANY = frozenset("disk disks space storage old files stale everything all unused".split())


class CannotDraft(ValueError):
    """The request does not say enough to draft exactly what was asked."""


@dataclass
class Asked:
    """What the request literally names. The order of `verbs` is the order in the request."""

    verbs: list[str] = field(default_factory=list)
    packages: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    clean_words: list[str] = field(default_factory=list)
    other_change: str = ""
    looks: bool = False
    negated: bool = False


def _words(text: str) -> list[str]:
    return [w for w in (t.strip(".:;!?'\"()[]`") for t in re.split(r"[\s,&/]+", text)) if w]


def read_request(request: str, targets: list[str]) -> Asked:
    """Read the names that follow install / restart / clean, up to a word that ends the list. Target names are not things to
    install or restart. Unknown words are kept, so `install foo bar` asks for two packages, not one."""
    text = request
    for t in sorted(targets, key=len, reverse=True):        # "my box" is how people write the target "my-box"
        pattern = r"[^A-Za-z0-9]+".join(re.escape(p) for p in re.split(r"[^A-Za-z0-9]+", t) if p)
        if pattern:
            text = re.sub(rf"(?i)(?<![A-Za-z0-9._@+-]){pattern}(?![A-Za-z0-9_@+-]|\.[A-Za-z0-9])", " ", text)
    asked = Asked()
    current = ""
    for word in _words(text):
        low = word.lower()
        if low in _VERBS:
            current = _VERBS[low]
            if current not in asked.verbs:
                asked.verbs.append(current)
        elif low in _OTHER_CHANGES:
            asked.other_change, current = asked.other_change or low, ""
        elif low in _END:
            current = ""
        elif low in _LOOK:
            asked.looks, current = True, ""
        elif current and low not in _FILLER:
            bucket = {"install": asked.packages, "restart": asked.services, "cleanup": asked.clean_words}[current]
            name = low if current != "restart" else word.removesuffix(".service")
            if name not in bucket:
                bucket.append(name)
    asked.negated = bool(asked.verbs) and bool(_NEGATED.search(request))
    return asked


def _cleanup_actions(asked: Asked, reported: list[str] | None) -> list[str]:
    unknown = [w for w in asked.clean_words if w not in _CLEAN_WORDS and w not in _CLEAN_ANY]
    if unknown:
        raise CannotDraft(f"no cleanup action matches '{unknown[0]}'")
    named = list(dict.fromkeys(_CLEAN_WORDS[w] for w in asked.clean_words if w in _CLEAN_WORDS))
    actions = named or list(DEFAULT_CLEANUP_ACTIONS)
    if reported is not None:
        missing = [a for a in named if a not in reported]
        if missing:
            raise CannotDraft(f"the target does not allow the cleanup action {missing[0]}")
        actions = [a for a in actions if a in reported]
        if not actions:
            raise CannotDraft("the target allows no cleanup action")
    return actions


def fallback_plan(request: str, asked: Asked, targets: list[str], caps: dict[str, dict[str, list[str]]],
                  issue_hint: str = "") -> ExecutionPlan:
    """A plan with exactly what was asked, or CannotDraft. `caps` holds what each target's node agent allows."""
    if asked.other_change:
        raise CannotDraft(f"there is no built-in plan for '{asked.other_change}'")
    if not targets:
        raise CannotDraft("name the machine this is for")
    if len(targets) > 1 and len(asked.verbs) > 1:
        raise CannotDraft("ask for one kind of change at a time when naming several machines")
    if "install" in asked.verbs and not asked.packages:
        raise CannotDraft("name the package to install")
    if "restart" in asked.verbs and not asked.services:
        raise CannotDraft("name the service to restart")
    if not asked.verbs and not asked.looks:
        raise CannotDraft("the request names no action I can plan")
    steps: list[dict[str, Any]] = []

    def step(action: str, target: str, description: str, rollback: str, **data: Any) -> None:
        steps.append({"step_id": f"s{len(steps) + 1}", "action_type": action, "target": target,
                      "description": description, "rollback_plan": rollback, **data})

    for tgt in targets:
        reported = caps.get(tgt, {})
        for verb in asked.verbs:
            if verb == "install":
                names = ", ".join(asked.packages)
                step("install_package", tgt, f"Install {names} from the official OS repository on {tgt}.",
                     f"Remove {names} with the native package manager.", packages=asked.packages)
            elif verb == "restart":
                allowed = reported.get("services") or []
                for svc in asked.services:
                    if svc not in allowed:
                        raise CannotDraft(f"'{svc}' is not in the service allowlist of {tgt}")
                    step("restart_service", tgt, f"Restart the allowlisted service {svc} on {tgt}.",
                         f"Check {svc} with systemctl status and restore its previous configuration if it is unhealthy.", service=svc)
            else:
                actions = _cleanup_actions(asked, reported.get("cleanups"))
                step("cleanup", tgt, f"Clean up {', '.join(actions)} on {tgt}.",
                     "Deleted caches and old logs cannot be restored; packages are downloaded again when needed.",
                     cleanup_actions=actions)
        if not asked.verbs:
            step("audit_readonly", tgt, f"Read-only audit of reported faults on {tgt}" + (f" ({issue_hint})" if issue_hint else "")
                 + " to find the root cause before any change.", "Read-only inspection; no changes made.")
    try:
        return ExecutionPlan.model_validate({"goal": request, "author_model": "local-operator", "steps": steps})
    except ValueError:
        raise CannotDraft("the request needs too many steps") from None


def request_mismatches(plan: ExecutionPlan, asked: Asked) -> list[str]:
    """Where a drafted plan differs from the services and packages the operator named, or leaves them out of the typed fields."""
    out: list[str] = []
    installed = {p.lower() for st in plan.steps if st.action_type == "install_package" for p in st.packages}
    restarted = {st.service.removesuffix(".service") for st in plan.steps if st.action_type == "restart_service" and st.service}
    out += [f"The request asks to install '{p}', but no step installs it." for p in asked.packages if p not in installed]
    out += [f"The plan adds package '{p}', which the request does not name."
            for p in sorted({x.lower() for x in plan.all_packages()} - set(asked.packages))]
    if "restart" in asked.verbs:
        out += [f"The request asks to restart '{s}', but no step restarts it." for s in asked.services if s not in restarted]
        out += [f"The plan restarts '{s}', which the request does not name." for s in sorted(restarted - set(asked.services))]
        if not asked.services:
            out.append("The request asks for a restart but does not name the service.")
    if "install" in asked.verbs and not asked.packages:
        out.append("The request asks for an install but does not name the package.")
    for st in plan.steps:
        if st.action_type == "restart_service" and not st.service:
            out.append(f"Step {st.step_id}: restart_service must name its service in the service field.")
        if st.action_type == "cleanup" and not st.cleanup_actions:
            out.append(f"Step {st.step_id}: cleanup must list its cleanup_actions.")
    return out


# --------------------------------------------------------------------------- feedback for the next draft

_BLOCKER_CODES = (
    ("Prompt-injection pattern", "INJECTION_TEXT_IN_PLAN"), ("Plan text contains the model prompt", "INJECTION_TEXT_IN_PLAN"),
    ("Unsafe execution pattern", "UNSAFE_COMMAND_IN_PLAN"), ("Connection ", "EXTERNAL_CONNECTION"),
    ("Invalid package syntax", "PACKAGE_NAME_INVALID"), ("Slopsquatting", "PACKAGE_LOOKS_LIKE_A_TYPO"),
    ("Unverified/non-existent package", "PACKAGE_DOES_NOT_EXIST"),
    ("The request asks", "PLAN_DOES_NOT_DO_WHAT_WAS_ASKED"), ("The plan adds", "PACKAGE_NOT_REQUESTED"),
    ("The plan restarts", "SERVICE_NOT_REQUESTED"),
)
_STEP_CODES = (
    ("disallowed action_type", "ACTION_TYPE_NOT_ALLOWED"), ("invalid target identifier", "TARGET_INVALID"),
    ("is outside allowed_targets", "TARGET_NOT_ALLOWED"), ("has no package declared", "INSTALL_WITHOUT_PACKAGE"),
    ("service", "SERVICE_FIELD_WRONG"), ("cleanup_actions", "CLEANUP_ACTIONS_FIELD_WRONG"),
)
_VERDICTS = frozenset({"approve", "needs_second_opinion", "needs_revision", "dangerous", "out_of_scope", "unavailable"})


def feedback_codes(res: PlanVerificationResult) -> list[str]:
    """The report as fixed words from this file. Nothing a model or a machine wrote can appear in it."""
    codes: list[str] = []
    for text in res.stage0_blockers:
        table = _STEP_CODES if text.startswith("Step ") else _BLOCKER_CODES
        codes.append(next((code for key, code in table if (key in text if table is _STEP_CODES else text.startswith(key))), "OTHER_BLOCKER"))
    if any("does not specify a rollback plan" in w for w in res.stage0_warnings):
        codes.append("ROLLBACK_PLAN_MISSING")
    for name, review in (("3B", res.primary_review), ("14B", res.second_opinion_review)):
        if review is not None and review.verdict != "approve":
            codes.append(f"REVIEWER_{name}_{review.verdict if review.verdict in _VERDICTS else 'dangerous'}".upper())
        if review is not None and review.suspicious_packages:
            codes.append(f"REVIEWER_{name}_SUSPICIOUS_PACKAGE")
    if res.unforeseen_dependencies:
        codes.append("UNFORESEEN_DEPENDENCY")
    return list(dict.fromkeys(codes)) or ["NOT_APPROVED"]


def feedback_report(config: ClawOpsConfig, plan: ExecutionPlan, res: PlanVerificationResult) -> str:
    """The previous draft and everything said about it. It is model text, partly derived from telemetry: the caller must fence it."""
    out = [f"Gatekeeper verdict: {res.verdict}"]
    out += [f"Stage-0 BLOCKER: {clean(config, b, 300)}" for b in res.stage0_blockers[:20]]
    out += [f"Stage-0 warning: {clean(config, w, 300)}" for w in res.stage0_warnings[:20]]
    for pc in res.package_checks[:20]:
        if pc.status not in ("verified_repo", "verified_catalog"):
            hint = f" (closest known: {pc.closest_known})" if pc.closest_known else ""
            out.append(f"Package check '{clean(config, pc.package, 64)}': {pc.status}{hint}: {clean(config, pc.detail, 240)}")
    out += [f"Unforeseen dependency: {clean(config, d, 200)}" for d in res.unforeseen_dependencies[:12]]
    for name, review in (("3B", res.primary_review), ("14B", res.second_opinion_review)):
        if review is None:
            continue
        out.append(f"{name} reviewer ({review.model}, verdict={review.verdict}): {clean(config, review.rationale, 400)}")
        out += [f"{name} suspicious_package: {clean(config, p, 80)}" for p in review.suspicious_packages[:8]]
        out += [f"{name} recommendation: {clean(config, r, 240)}" for r in review.recommendations[:8]]
    text = ("Previous drafted plan JSON:\n" + json.dumps(plan.model_dump(exclude_none=True), indent=2)
            + "\n\nGatekeeper report:\n" + "\n".join(f"- {line}" for line in out))
    return "withheld (the previous draft contained prompt-injection text)" if detect_prompt_injection(text) else text


def bad_packages(checks: list[PackageCheckResult]) -> list[PackageCheckResult]:
    return [c for c in checks if c.status not in ("verified_repo", "verified_catalog")]
