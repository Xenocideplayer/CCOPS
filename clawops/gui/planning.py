"""Deterministic half of the Console's Plan & verify: what the operator literally asked for, a plan drafted from only that,
and a check that a model's draft does not swap it for something else.

A change is an action, a name and a machine, all three written by the operator. A request for a change that is not understood to
the last word is refused, with the words that were not understood: nothing is dropped, guessed or moved to another machine.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from clawops.cleanup import DEFAULT_CLEANUP_ACTIONS
from clawops.config import ClawOpsConfig
from clawops.fleetview import safe_text as clean
from clawops.plan_verifier import MUTATING_PLAN_ACTIONS, ExecutionPlan, PackageCheckResult, PlanVerificationResult
from clawops.scrubber import detect_prompt_injection

_VERBS = {"install": "install", "reinstall": "install", "restart": "restart", "clean": "cleanup", "cleanup": "cleanup",
          "vacuum": "cleanup", "prune": "cleanup"}
# Changes no plan is drafted for: they are refused, never turned into something else.
_OTHER_CHANGES = frozenset("""upgrade update downgrade remove uninstall purge delete wipe stop start enable disable reboot shutdown
    configure deploy setup clone create migrate move add get change set reset rollback reload kill format""".split())
_LOOK = frozenset("""fix repair solve resolve troubleshoot diagnose investigate audit inspect check why issue issues problem
    problems degraded critical error errors fail fails failed failing broken wrong""".split())
_BEFORE_MACHINE = frozenset("on onto in into to at across".split())
# Words that are neither a name nor ignorable. One of them in a change request means it says more than a plan could do.
_NOT_A_NAME = frozenset("""from for with via using if when unless until because since after before while so as over by that which who is
    are was were be but or nor than instead""".split())
_LEAVES_OUT = frozenset("""not no never without except excluding exclude excludes skip skipping only just don't don’t dont
    avoid ignore ignoring""".split())
_AND = frozenset(", and then plus".split())
_SOFT = frozenset("please now again also both too the a an my our this these safely".split())
_LEAD = frozenset("hey hi can could would will you i we want need like to let's lets".split())
_KIND = {"install": frozenset("of latest package packages".split()), "restart": frozenset("of service services daemon unit".split()),
         "cleanup": frozenset("of up".split())}
_MACHINE_NOUNS = frozenset("server machine host node box".split())
_CLEAN_WORDS = {"journal": "journal_vacuum", "journals": "journal_vacuum", "logs": "journal_vacuum", "log": "journal_vacuum",
                "cache": "pkg_cache", "caches": "pkg_cache", "pkg": "pkg_cache", "tmp": "tmp_prune", "temp": "tmp_prune",
                "temporary": "tmp_prune", "docker": "docker_dangling"}
_CLEAN_ANY = frozenset("disk disks space storage old files stale everything all unused package".split())


class CannotDraft(ValueError):
    """The request does not say enough to draft exactly what was asked."""


@dataclass
class Change:
    """One requested change. `names` are packages, services (without `.service`) or cleanup actions; a cleanup without names
    means the default ones."""

    verb: str
    names: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    also_machine: str = ""      # a name that is also a known machine: only clear when the change names its own machine


@dataclass
class Asked:
    """What the request literally asks for. With `refusal` set it was not understood completely, and nothing may be drafted."""

    changes: list[Change] = field(default_factory=list)
    refusal: str = ""

    @property
    def packages(self) -> list[str]:
        return list(dict.fromkeys(n for c in self.changes if c.verb == "install" for n in c.names))

    @property
    def targets(self) -> list[str]:
        return list(dict.fromkeys(t for c in self.changes for t in c.targets))


def _tokens(text: str) -> list[str]:
    """Words, with a "," wherever punctuation separates two parts."""
    out: list[str] = []
    for raw in re.sub(r"[,/&]", " , ", text).split():
        word = raw.strip(".:;!?'\"()[]`") if raw != "," else ""
        if word:
            out.append(word)
        if not word or raw[-1] in ".:;!?":
            out.append(",")
    return out


def _pieces(text: str) -> list[str]:
    return [p for p in re.split(r"[^a-z0-9]+", text.lower()) if p]


class _Reader:
    """Reads `<verb> <names> on <machines>`, repeated. Every word must have a place in that form; anything else is refused."""

    def __init__(self, request: str, machines: list[str]) -> None:
        self.tok = _tokens(request)
        self.low = [t.lower() for t in self.tok]
        self.machines = sorted(((_pieces(m), m) for m in machines), key=lambda x: (-len(x[0]), x[1]))
        self.i = 0

    def machine_at(self, i: int) -> tuple[str, int] | None:
        """The machine named by the whole words from position i, and the position after it. "my box" is the machine "my-box"."""
        for want, name in self.machines:
            got: list[str] = []
            j = i
            while j < len(self.tok) and self.tok[j] != "," and len(got) < len(want):
                got += _pieces(self.low[j].removesuffix("'s"))
                j += 1
            if want and got == want:
                return name, j
        return None

    def skip(self, words: frozenset[str]) -> None:
        while self.i < len(self.low) and self.low[self.i] in words:
            self.i += 1

    def word(self) -> str:
        return self.low[self.i] if self.i < len(self.low) else ""

    def refuse(self, why: str = "I did not understand") -> CannotDraft:
        rest = " ".join(self.tok[self.i:]).replace(" ,", ",").strip(" ,")
        return CannotDraft(f"{why} '{rest[:80]}'" if rest else "name the machine this is for")

    def read_machines(self) -> list[str]:
        found: list[str] = []
        while True:
            start = self.i
            if found:
                self.skip(_SOFT | _AND)
                if self.word() in _BEFORE_MACHINE:       # "on web and on db"
                    self.i += 1
            while self.machine_at(self.i) is None and self.word() in _SOFT:
                self.i += 1
            hit = self.machine_at(self.i)
            if hit is None:
                if found:
                    self.i = start
                    return found
                raise self.refuse("I know no machine called")
            name, after = hit
            while after < len(self.low) and self.low[after] in _MACHINE_NOUNS | _SOFT:
                after += 1
            if found and self.low[after:after + 1] and self.low[after] in _BEFORE_MACHINE:
                self.i = start              # "on web and nginx on db": the second word is a name, not a machine
                return found
            if name not in found:
                found.append(name)
            self.i = after
            if self.i < len(self.low) and self.low[self.i] not in _AND:
                return found

    def read_change(self, verb: str) -> Change:
        change = Change(verb)
        words: list[str] = []
        while self.i < len(self.low):
            word = self.word()
            if verb == "cleanup" and not words and word not in _CLEAN_WORDS and self.machine_at(self.i):    # "clean up web"
                change.targets = self.read_machines()
                break
            if word in _VERBS:
                break
            if word in _BEFORE_MACHINE:
                self.i += 1
                change.targets = self.read_machines()
                break
            if word in _NOT_A_NAME or word in _LOOK:
                raise self.refuse()
            if hit := self.machine_at(self.i):
                change.also_machine = hit[0]
            if word not in _AND | _SOFT | _KIND[verb]:
                words.append(self.tok[self.i].removesuffix(".service") if verb == "restart" else word)
            self.i += 1
        if verb == "cleanup":
            unknown = [w for w in words if w not in _CLEAN_WORDS and w not in _CLEAN_ANY]
            if unknown:
                raise CannotDraft(f"no cleanup action matches '{unknown[0]}'")
            words = [_CLEAN_WORDS[w] for w in words if w in _CLEAN_WORDS]
        elif not words:
            raise CannotDraft("name the package to install" if verb == "install" else "name the service to restart")
        change.names = list(dict.fromkeys(words))
        return change

    def read(self) -> list[Change]:
        changes: list[Change] = []
        first: list[str] = []               # "on web, restart nginx"
        self.skip(_LEAD | _SOFT | _AND)
        if self.word() in _BEFORE_MACHINE:
            self.i += 1
            first = self.read_machines()
        while True:
            at = self.i
            self.skip(_AND | _SOFT)
            if self.i >= len(self.low):
                break
            if changes and changes[-1].targets and self.i == at:
                raise self.refuse()         # nothing separates this from the machine before it
            if self.word() in _VERBS:
                verb = _VERBS[self.word()]
                self.i += 1
                changes.append(self.read_change(verb))
                continue
            if not changes or not changes[-1].targets:
                raise self.refuse()
            # "install jq on web and htop on db": the same verb again, but only when it is clear where each name belongs.
            start = self.i
            more = self.read_change(changes[-1].verb)
            if not more.targets or len(changes[-1].targets) > 1:
                self.i = start
                raise self.refuse("say what to do, and on which machine, for")
            changes.append(more)
        named = {t for c in changes for t in c.targets} | set(first)
        open_changes = [c for c in changes if not c.targets]
        unclear = next((c.also_machine for c in open_changes if c.also_machine), "")
        if unclear:
            raise CannotDraft(f"'{unclear}' is also the name of a machine; say what to do and on which machine")
        if first and len(open_changes) != len(changes):
            raise CannotDraft("name the machine after each change")
        if open_changes and named:
            if len(named) > 1:
                raise CannotDraft("name the machine after each change")
            for c in open_changes:
                c.targets = list(named)
        return changes


def read_request(request: str, machines: list[str]) -> Asked:
    """Read the changes a request asks for, each with its own names and machines. A request for a change that is not understood
    to the last word is refused. A request that only asks to look at something has no changes and no refusal."""
    reader = _Reader(request, machines)
    words: list[str] = []
    i = 0
    while i < len(reader.low):              # a machine called "update-server" does not ask for an update
        hit = reader.machine_at(i)
        words.append("" if hit else reader.low[i])
        i = hit[1] if hit else i + 1
    other = next((w for w in words if w in _OTHER_CHANGES), "")
    if other:
        return Asked(refusal=f"there is no built-in plan for '{other}'")
    if not any(w in _VERBS for w in words):
        return Asked() if any(w in _LOOK for w in words) else Asked(refusal="the request names no action I can plan")
    left_out = next((w for w in words if w in _LEAVES_OUT), "")
    if left_out:
        return Asked(refusal=f"the request says what to leave out ('{left_out}'); ask only for what should be done")
    try:
        changes = reader.read()
        for c in changes:
            if c.targets:
                continue
            if len(machines) != 1:
                raise CannotDraft("name the machine this is for")
            c.targets = list(machines)
    except CannotDraft as exc:
        return Asked(refusal=str(exc))
    return Asked(changes=changes)


def _cleanup_actions(names: list[str], reported: list[str] | None) -> list[str]:
    actions = names or list(DEFAULT_CLEANUP_ACTIONS)
    if reported is not None:
        missing = [a for a in names if a not in reported]
        if missing:
            raise CannotDraft(f"the target does not allow the cleanup action {missing[0]}")
        actions = [a for a in actions if a in reported]
        if not actions:
            raise CannotDraft("the target allows no cleanup action")
    return actions


def _unit(service: str) -> str:
    return service.removesuffix(".service")


def fallback_plan(request: str, asked: Asked, targets: list[str], caps: dict[str, dict[str, list[str]]],
                  issue_hint: str = "") -> ExecutionPlan:
    """A plan with exactly what was asked, or CannotDraft. `caps` holds what each target's node agent allows. `targets` are the
    machines to look at when no change was asked for."""
    if asked.refusal:
        raise CannotDraft(asked.refusal)
    if not asked.changes and not targets:
        raise CannotDraft("name the machine this is for")
    steps: list[dict[str, Any]] = []

    def step(action: str, target: str, description: str, rollback: str, **data: Any) -> None:
        steps.append({"step_id": f"s{len(steps) + 1}", "action_type": action, "target": target,
                      "description": description, "rollback_plan": rollback, **data})

    for change in asked.changes:
        for tgt in change.targets:
            reported = caps.get(tgt, {})
            if change.verb == "install":
                names = ", ".join(change.names)
                step("install_package", tgt, f"Install {names} from the official OS repository on {tgt}.",
                     f"Remove {names} with the native package manager.", packages=change.names)
            elif change.verb == "restart":
                allowed = reported.get("services") or []
                for name in change.names:
                    svc = next((s for s in (name, f"{name}.service") if s in allowed), "")    # as the node spells it
                    if not svc:
                        raise CannotDraft(f"'{name}' is not in the service allowlist of {tgt}")
                    step("restart_service", tgt, f"Restart the allowlisted service {svc} on {tgt}.",
                         f"Check {svc} with systemctl status and restore its previous configuration if it is unhealthy.", service=svc)
            else:
                actions = _cleanup_actions(change.names, reported.get("cleanups"))
                step("cleanup", tgt, f"Clean up {', '.join(actions)} on {tgt}.",
                     "Deleted caches and old logs cannot be restored; packages are downloaded again when needed.",
                     cleanup_actions=actions)
    if not asked.changes:
        for tgt in targets:
            step("audit_readonly", tgt, f"Read-only audit of reported faults on {tgt}" + (f" ({issue_hint})" if issue_hint else "")
                 + " to find the root cause before any change.", "Read-only inspection; no changes made.")
    try:
        return ExecutionPlan.model_validate({"goal": request, "author_model": "local-operator", "steps": steps})
    except ValueError:
        raise CannotDraft("the request needs too many steps") from None


def request_mismatches(plan: ExecutionPlan, asked: Asked) -> list[str]:
    """Where a drafted plan changes something that was not asked for, or leaves out something that was. Every change is compared
    as (action, name, machine). Read-only steps may be added."""
    if asked.refusal:
        return [f"The request asks for something no plan can be drafted for: {asked.refusal}."]
    wanted = {(c.verb, n, t) for c in asked.changes for n in (c.names or [""]) for t in c.targets}
    any_cleanup = {t for verb, name, t in wanted if verb == "cleanup" and not name}
    done: set[tuple[str, str, str]] = set()
    out: list[str] = []
    for st in plan.steps:
        if st.action_type == "install_package":
            done |= {("install", p.lower(), st.target) for p in st.packages}
            continue
        if st.packages:
            out.append(f"Step {st.step_id}: only install_package may list packages.")
        if st.action_type == "restart_service":
            if st.service:
                done.add(("restart", _unit(st.service), st.target))
            else:
                out.append(f"Step {st.step_id}: restart_service must name its service in the service field.")
        elif st.action_type == "cleanup":
            done |= {("cleanup", a, st.target) for a in st.cleanup_actions}
            if not st.cleanup_actions:
                out.append(f"Step {st.step_id}: cleanup must list its cleanup_actions.")
        elif st.action_type in MUTATING_PLAN_ACTIONS:
            out.append(f"The plan has a {st.action_type} step on '{st.target}', which the request does not ask for.")
    for verb, name, target in sorted(wanted - done):
        if name:
            does = {"install": "installs", "restart": "restarts", "cleanup": "cleans"}[verb]
            what = {"install": "install", "restart": "restart", "cleanup": "clean up"}[verb]
            out.append(f"The request asks to {what} '{name}' on '{target}', but no step {does} it there.")
        elif not any(v == "cleanup" and t == target for v, _, t in done):
            out.append(f"The request asks to clean up '{target}', but no step does that.")
    for verb, name, target in sorted(done - wanted):
        if verb == "cleanup" and target in any_cleanup and name in DEFAULT_CLEANUP_ACTIONS:
            continue
        does = {"install": "installs", "restart": "restarts", "cleanup": "cleans up"}[verb]
        out.append(f"The plan {does} '{name}' on '{target}', which the request does not ask for.")
    return out


# --------------------------------------------------------------------------- feedback for the next draft

_BLOCKER_CODES = (
    ("Prompt-injection pattern", "INJECTION_TEXT_IN_PLAN"), ("Plan text contains the model prompt", "INJECTION_TEXT_IN_PLAN"),
    ("Unsafe execution pattern", "UNSAFE_COMMAND_IN_PLAN"), ("Connection ", "EXTERNAL_CONNECTION"),
    ("Invalid package syntax", "PACKAGE_NAME_INVALID"), ("Slopsquatting", "PACKAGE_LOOKS_LIKE_A_TYPO"),
    ("Unverified/non-existent package", "PACKAGE_DOES_NOT_EXIST"),
    ("The request asks", "PLAN_DOES_NOT_DO_WHAT_WAS_ASKED"), ("The plan installs", "PACKAGE_NOT_REQUESTED"),
    ("The plan restarts", "SERVICE_NOT_REQUESTED"), ("The plan cleans", "CLEANUP_NOT_REQUESTED"),
    ("The plan has", "CHANGE_NOT_REQUESTED"),
)
_STEP_CODES = (
    ("only install_package may list packages", "PACKAGES_FIELD_WRONG"), ("disallowed action_type", "ACTION_TYPE_NOT_ALLOWED"), ("invalid target identifier", "TARGET_INVALID"),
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
