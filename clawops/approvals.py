"""One approval queue and one decision log, usable from the GUI, Discord (via the CLI) or a terminal.

Flow
----
1. Something proposes a command and the gatekeeper says `dangerous` or `out_of_scope`.
   `request()` queues it. Only a redacted copy of the command is stored, for the human to read.
2. A human approves or denies it from the GUI, from Discord (the OpenClaw skill calls
   `clawops approvals approve/deny ... --via discord`) or from a terminal. The first decision wins;
   later attempts are refused. Every step is written to the decision log.
3. Just before running, the executor calls `consume()` with the *original* command. It succeeds
   only if a matching approval is granted, unexpired and unused, and it uses it up (single use).

A verified plan is queued with `request_plan()`. Its command is a hash of the complete plan, and the complete rendered
plan is stored next to it (`detail`) and shown by every front end. The plan itself is stored too (`plan`, the exact text the
hash was made from), so a dry-run check reads its steps as data and never guesses them from wording.

A dry-run check does not use an approval up. It asks `approved_action()`, which enforces the same time window as `consume()`,
and is logged as `dry_run_checked`. Only `consume()` writes `used`.

An approval is bound to a hash of the exact command, scope and target. Approving one command can never
authorise a different one, and the stored text is never trusted for execution.

This module records and checks decisions. It executes nothing.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import sqlite3
import time
from typing import Any, Iterable

from clawops.config import ClawOpsConfig, RedactionConfig
from clawops.osinfo.textsafe import is_invisible
from clawops.plan_verifier import (
    PLAN_COMMAND_PREFIX, ExecutionPlan, canonical_plan_json, plan_approval_command, render_human_plan,
)
from clawops.scrubber import redact_text
from clawops.store import StateStore

VIA = ("gui", "discord", "cli")
DEFAULT_TTL_S = 900          # a request waits this long for a human
VALID_AFTER_APPROVAL_S = 900  # an approval can be used for this long
MAX_DETAIL = 65536            # characters of plan text; a longer plan is refused, never cut
NEEDS_APPROVAL = ("dangerous", "out_of_scope")

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    ts REAL NOT NULL,
    expires REAL NOT NULL,
    state TEXT NOT NULL,
    target_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    stage TEXT NOT NULL,
    reason TEXT NOT NULL,
    command TEXT NOT NULL,
    scope TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    decided_ts REAL,
    decided_via TEXT,
    used_ts REAL,
    detail TEXT NOT NULL DEFAULT '',
    plan TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_approvals_state ON approvals(state, expires);
CREATE INDEX IF NOT EXISTS idx_approvals_fp ON approvals(fingerprint);
"""
# At most one waiting request per command, even when two callers ask at the same moment.
PENDING_UNIQUE = "CREATE UNIQUE INDEX IF NOT EXISTS ux_approvals_pending ON approvals(fingerprint) WHERE state='pending'"


class ApprovalError(ValueError):
    """The approval cannot be created or decided (unknown, expired, already decided, bad input)."""


def fingerprint(command: str, scope: str, target: str) -> str:
    h = hashlib.sha256()
    for part in (command, scope, target):
        data = part.encode("utf-8")
        h.update(len(data).to_bytes(4, "big"))
        h.update(data)
    return h.hexdigest()


# Only secret-like values count as "hidden from the approver". Addresses and MACs are ordinary parts of ops commands
# (`ssh <address> ...`): they are masked in the display but do not stop the request.
_SECRETS_ONLY = RedactionConfig(redact_private_ips=False, redact_tailnet_ips=False, redact_mac_addresses=False,
                                redact_service_tags=True)


def _secret_rules(config: ClawOpsConfig | None) -> RedactionConfig:
    if config is not None and config.redaction.custom_literals:
        return _SECRETS_ONLY.model_copy(update={"custom_literals": list(config.redaction.custom_literals)})
    return _SECRETS_ONLY


def _hidden_from_approver(config: ClawOpsConfig | None, text: str) -> bool:
    """True if showing `text` to the approver would hide part of it (a secret, a service tag, a configured literal) or
    if it contains characters that cannot be shown or cannot be told apart on screen. Anything outside ASCII counts:
    right-to-left letters reorder a command and lookalike letters (Cyrillic `а`) spell a different name.
    Addresses are not counted: they are masked but stay readable."""
    return redact_text(text, _secret_rules(config))[0] != text or any(
        (not ch.isprintable() or is_invisible(ch) or ord(ch) > 127) and ch != "\t" for ch in text)


def _plain(config: ClawOpsConfig | None, text: object, limit: int, *, show_addresses: bool = False) -> str:
    """Display copy. With `show_addresses` (the command, scope and target) private addresses stay readable: masking them
    made two `ssh <address> reboot` commands to different hosts look identical and made long commands grow past the cut-off."""
    value = str(text)
    if config is not None:
        rules = config.redaction
        if show_addresses:
            rules = rules.model_copy(update={"redact_private_ips": False, "redact_tailnet_ips": False,
                                             "redact_mac_addresses": False})
        value, _ = redact_text(value, rules)
    # Newlines and tabs are shown as visible marks so a command cannot fake extra lines in a listing.
    return "".join(c if c.isprintable() else ("\u23ce" if c == "\n" else "\u21e5" if c == "\t" else " ") for c in value)[:limit]


def _strings(value: Any, path: str = "") -> list[tuple[str, str]]:
    """Every string inside a plan, with the name of the field it is in."""
    if isinstance(value, str):
        return [(path, value)]
    if isinstance(value, dict):
        return [x for k, v in value.items() for x in _strings(v, f"{path}.{k}" if path else str(k))]
    if isinstance(value, list):
        return [x for i, v in enumerate(value, 1) for x in _strings(v, f"{path} {i}")]
    return []


def _hash_matches(command: str, plan: str) -> bool:
    return command == PLAN_COMMAND_PREFIX + hashlib.sha256(plan.encode("utf-8")).hexdigest()


class ApprovalQueue:
    def __init__(self, store: StateStore, config: ClawOpsConfig | None = None) -> None:
        self.store = store
        self.config = config
        with store._connect() as conn:
            conn.executescript(SCHEMA)
            have = {r["name"] for r in conn.execute("PRAGMA table_info(approvals)")}
            for column in ("detail", "plan"):
                if column in have:
                    continue
                try:                                                # the table was made by an older version
                    conn.execute(f"ALTER TABLE approvals ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
                except sqlite3.OperationalError as exc:
                    if "duplicate column" not in str(exc):          # another process added it a moment ago
                        raise
            try:
                conn.execute(PENDING_UNIQUE)
            except sqlite3.IntegrityError:
                pass            # an older database that already holds two waiting copies: the lookup below still finds one

    # -- helpers
    def _log(self, row: dict[str, Any], outcome: str, via: str | None = None, **extra: int) -> None:
        details: dict[str, Any] = {"ref": row["id"], "verdict": row["verdict"], **extra}
        if via:
            details["via"] = via
        try:
            self.store.record_action(row["target_id"], "approval", outcome, details)
        except (OSError, sqlite3.Error):
            # The decision itself is already in the approvals table. A log that cannot be written must not turn a
            # decision that happened into an error (or leave an approval used while its caller was told it failed).
            logging.getLogger("clawops.approvals").warning("could not write the decision log entry for %s", row["id"])

    def _expire(self, conn: Any, now: float) -> list[dict[str, Any]]:
        rows = [dict(r) for r in conn.execute(
            "SELECT * FROM approvals WHERE state='pending' AND expires<=?", (now,)).fetchall()]
        for r in rows:
            conn.execute("UPDATE approvals SET state='expired' WHERE id=? AND state='pending'", (r["id"],))
        return rows

    def sweep(self) -> int:
        now = time.time()
        with self.store._connect() as conn:
            expired = self._expire(conn, now)
        for r in expired:
            self._log(r, "expired")
        return len(expired)

    # -- queue
    def request(self, command: str, scope: str, target: str, verdict: str, stage: str, reason: str = "",
                ttl: int = DEFAULT_TTL_S, *, detail: str = "", plan: str = "") -> dict[str, Any]:
        """Queue a blocked command. `detail` and `plan` are the complete plan behind a plan hash, as shown and as data
        (see `request_plan`)."""
        if verdict not in NEEDS_APPROVAL:
            raise ApprovalError("Only blocked commands need approval; safe commands never reach the queue.")
        if not command.strip() or len(command) > 500 or len(scope) > 200 or len(target) > 80:
            raise ApprovalError("Command, scope or target is empty or too long.")
        # The person approving sees a cleaned, redacted copy. If cleaning changes anything, part of what would run is
        # hidden from them (`token=$(curl ... | sh)` shows as `token=[REDACTED]`), so such a command is never queued.
        if any(_hidden_from_approver(self.config, part) for part in (command, scope, target)):
            raise ApprovalError("The command, scope or target contains a secret-like value, a service tag or hidden "
                                "characters that would not be shown to the person approving it. Remove them and ask again.")
        # What is shown must be all of what would run: nothing may be cut off the end of the displayed copy.
        for part, limit, kind in ((command, 500, "command"), (scope, 200, "scope"), (target, 80, "target")):
            if len(_plain(self.config, part, 10**6, show_addresses=True)) > limit:
                raise ApprovalError(f"The {kind} would be shown cut short to the person approving it. Shorten it and ask again.")
        if command.startswith(PLAN_COMMAND_PREFIX) != bool(detail) or bool(plan) != bool(detail):
            raise ApprovalError("A plan can only be queued together with its complete text.")
        if plan and not _hash_matches(command, plan):
            raise ApprovalError("The stored plan is not the plan this request names.")
        if len(detail) > MAX_DETAIL:
            raise ApprovalError("The plan is too long to show in full to the person approving it. Split it and ask again.")
        if any("\t" in line or _hidden_from_approver(self.config, line) for line in detail.split("\n")):
            raise ApprovalError("The plan contains text that would not be shown exactly to the person approving it.")
        ttl = max(30, min(int(ttl), 86400))
        fp = fingerprint(command, scope, target)
        now = time.time()
        shared: dict[str, Any] | None = None        # the same request, already waiting
        with self.store._connect() as conn:
            self._expire(conn, now)
            existing = conn.execute(
                "SELECT * FROM approvals WHERE fingerprint=? AND state='pending' AND expires>?", (fp, now)).fetchone()
            row = {
                "id": secrets.token_hex(6), "ts": now, "expires": now + ttl, "state": "pending",
                "target_id": _plain(self.config, target, 80, show_addresses=True) or "unknown", "verdict": verdict,
                "stage": _plain(None, stage, 40), "reason": _plain(self.config, reason, 240),
                "command": _plain(self.config, command, 500, show_addresses=True),
                "scope": _plain(self.config, scope, 200, show_addresses=True),
                "fingerprint": fp, "decided_ts": None, "decided_via": None, "used_ts": None,
                "detail": detail, "plan": plan,
            }
            if not existing:
                try:
                    conn.execute(
                        "INSERT INTO approvals (id, ts, expires, state, target_id, verdict, stage, reason, command, scope, "
                        "fingerprint, decided_ts, decided_via, used_ts, detail, plan) VALUES (:id,:ts,:expires,:state,:target_id,"
                        ":verdict,:stage,:reason,:command,:scope,:fingerprint,:decided_ts,:decided_via,:used_ts,:detail,:plan)", row)
                except sqlite3.IntegrityError:      # someone else queued the same command a moment ago: share that request
                    existing = conn.execute(
                        "SELECT * FROM approvals WHERE fingerprint=? AND state='pending' AND expires>?", (fp, now)).fetchone()
                    if existing is None:
                        raise
            if existing:
                shared = dict(existing)
                if shared["detail"] == detail:
                    shared = self._stronger(conn, shared, verdict, stage, reason)
        if shared is not None:
            if shared["detail"] != detail:          # same plan, other warnings: the approver must not decide on the old ones
                raise ApprovalError(f"This plan is already waiting (ref {shared['id']}) with different warnings. "
                                    "Decide that request first, then queue it again.")
            return self._public(shared)
        self._log(row, "requested")
        return self._public(row)

    def request_plan(self, plan: ExecutionPlan, user_request: str, warnings: Iterable[str] = (),
                     reason: str = "", ttl: int = DEFAULT_TTL_S) -> dict[str, Any]:
        """Queue a verified plan. The approver sees all of it and the approval is bound to all of it; a plan that cannot
        be shown completely and exactly is refused. `warnings` are the verifier's notes, shown under the plan."""
        for field, text in _strings(plan.model_dump(mode="json")):
            if "\t" in text or _hidden_from_approver(self.config, text):
                raise ApprovalError(f"The plan's {field} has a line break, a secret-like value or characters that would not be "
                                    "shown exactly to the person approving it. Change it and verify the plan again.")
            if "  " in text:
                raise ApprovalError(f"The plan's {field} has several spaces in a row, which can wrap on screen and look like "
                                    "a new line of the plan. Use single spaces and verify the plan again.")
        if "  " in user_request:
            raise ApprovalError("The user request has several spaces in a row. Use single spaces and ask again.")
        # Every plan string is plain ASCII now, so these two replacements only touch the template's own punctuation.
        detail = render_human_plan(plan, redact=False).replace("\u2014", "-").replace("\u2192", "->")
        # Model wording: secrets are masked, padding is collapsed and anything unusual is shown as an escape.
        notes = [json.dumps(re.sub(" {2,}", " ", redact_text(str(w), _secret_rules(self.config))[0]))[1:-1] for w in warnings]
        detail += "\n\n## Warnings\n" + ("\n".join(f"- {n}" for n in notes) or "- none")
        targets = sorted({s.target for s in plan.steps})
        target = ", ".join(targets)
        if len(target) > 80:
            target = f"{len(targets)} targets, all listed in the plan"
        return self.request(plan_approval_command(plan), user_request, target, "out_of_scope", "plan_verifier", reason, ttl,
                            detail=detail, plan=canonical_plan_json(plan))

    def _stronger(self, conn: Any, row: dict[str, Any], verdict: str, stage: str, reason: str) -> dict[str, Any]:
        """A repeat request shares the pending row, but a stronger warning replaces a milder one so the approver sees it."""
        if verdict == "dangerous" and row["verdict"] != "dangerous":
            row.update(verdict=verdict, stage=_plain(None, stage, 40), reason=_plain(self.config, reason, 240))
            conn.execute("UPDATE approvals SET verdict=?, stage=?, reason=? WHERE id=? AND state='pending'",
                         (row["verdict"], row["stage"], row["reason"], row["id"]))
        return row

    @staticmethod
    def _public(row: dict[str, Any]) -> dict[str, Any]:
        keys = ("id", "ts", "expires", "state", "target_id", "verdict", "stage", "reason", "command", "scope",
                "decided_ts", "decided_via", "used_ts", "detail")
        out = {k: row[k] for k in keys}
        out["fingerprint"] = row["fingerprint"][:12]
        return out

    def get(self, approval_id: str) -> dict[str, Any] | None:
        with self.store._connect() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return self._public(dict(row)) if row else None

    def pending(self) -> list[dict[str, Any]]:
        self.sweep()
        with self.store._connect() as conn:
            rows = conn.execute("SELECT * FROM approvals WHERE state='pending' ORDER BY ts DESC LIMIT 100").fetchall()
        return [self._public(dict(r)) for r in rows]

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.store._connect() as conn:
            rows = conn.execute("SELECT * FROM approvals WHERE state!='pending' ORDER BY ts DESC LIMIT ?",
                                (max(1, min(limit, 100)),)).fetchall()
        return [self._public(dict(r)) for r in rows]

    def decide(self, approval_id: str, approve: bool, via: str, *, fingerprint_prefix: str | None = None) -> dict[str, Any]:
        """First decision wins. `fingerprint_prefix` proves the decider saw this exact command."""
        if via not in VIA:
            raise ApprovalError("Unknown approval channel.")
        now = time.time()
        error: str | None = None
        expired: list[dict[str, Any]] = []
        withdrawn: list[dict[str, Any]] = []
        row: dict[str, Any] | None = None
        # Raise only after the transaction commits, so an expiry recorded here is never rolled back.
        with self.store._connect() as conn:
            expired = self._expire(conn, now)
            found = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if found is None:
                error = "No such approval request."
            else:
                row = dict(found)
                if fingerprint_prefix is not None and not secrets.compare_digest(
                        row["fingerprint"][:12].encode(), fingerprint_prefix[:12].ljust(12, "?").encode("utf-8", "replace")):
                    error = "The request changed. Reload and read it again."
                elif row["state"] != "pending":
                    error = f"Already {row['state']}."
                else:
                    new_state = "approved" if approve else "denied"
                    cur = conn.execute(
                        "UPDATE approvals SET state=?, decided_ts=?, decided_via=? WHERE id=? AND state='pending' AND expires>?",
                        (new_state, now, via, approval_id, now))
                    if cur.rowcount != 1:
                        error = "Already decided or expired."
                    else:
                        row.update(state=new_state, decided_ts=now, decided_via=via)
                        if not approve:
                            # The latest answer is no: an earlier approval of this same command that was never used is withdrawn.
                            withdrawn = [dict(r) for r in conn.execute(
                                "SELECT * FROM approvals WHERE fingerprint=? AND state='approved'", (row["fingerprint"],)).fetchall()]
                            conn.execute("UPDATE approvals SET state='denied' WHERE fingerprint=? AND state='approved'",
                                         (row["fingerprint"],))
        for r in expired:
            self._log(r, "expired")
        if error or row is None:
            raise ApprovalError(error or "No such approval request.")
        for r in withdrawn:
            r.update(state="denied")
            self._log(r, "denied", via)
        self._log(row, row["state"], via)
        return self._public(row)

    # -- dry-run check
    def approved_action(self, approval_id: str) -> tuple[dict[str, Any], ExecutionPlan | None]:
        """What a human approved and may still be acted on: the request, and for a plan its steps as data.

        Refused unless the approval is granted, unused and inside the same window `consume()` enforces. It uses nothing up,
        so it only authorises a dry-run; anything that changes a machine must call `consume()`."""
        now = time.time()
        with self.store._connect() as conn:
            found = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if found is None:
            raise ApprovalError("No such approval request.")
        row = dict(found)
        if row["state"] != "approved":
            raise ApprovalError(f"This request must be approved by a human first (it is {row['state']}).")
        if row["decided_ts"] is None or not now - VALID_AFTER_APPROVAL_S < row["decided_ts"] <= now + 60:
            raise ApprovalError("This approval has expired. Queue the request again and have it approved again.")
        if not row["command"].startswith(PLAN_COMMAND_PREFIX):
            return self._public(row), None
        if not _hash_matches(row["command"], row["plan"]):
            raise ApprovalError("The steps of this plan were not stored with the approval. Queue the plan again.")
        try:
            return self._public(row), ExecutionPlan.model_validate_json(row["plan"])
        except ValueError:
            raise ApprovalError("The stored plan cannot be read. Queue the plan again.") from None

    def record_dry_run(self, approval_id: str, via: str, *, sent: int, confirmed: int) -> None:
        """Log one dry-run check. The approval stays unused, so this is never written as `used`."""
        with self.store._connect() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if row is not None:
            self._log(dict(row), "dry_run_checked", via, sent=sent, confirmed=confirmed)

    # -- executor side
    def consume(self, command: str, scope: str, target: str) -> bool:
        """True exactly once per approval, only for the exact command that was approved."""
        fp = fingerprint(command, scope, target)
        now = time.time()
        with self.store._connect() as conn:
            row = conn.execute(
                "SELECT id FROM approvals WHERE fingerprint=? AND state='approved' AND decided_ts>? AND decided_ts<=? "
                "ORDER BY decided_ts DESC LIMIT 1", (fp, now - VALID_AFTER_APPROVAL_S, now + 60)).fetchone()
            if row is None:
                return False
            cur = conn.execute("UPDATE approvals SET state='used', used_ts=? WHERE id=? AND state='approved'",
                               (now, row["id"]))
            used = cur.rowcount == 1
            full = dict(conn.execute("SELECT * FROM approvals WHERE id=?", (row["id"],)).fetchone()) if used else None
        if used and full:
            self._log(full, "used")
        return used
