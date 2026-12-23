"""Approval queue API for the GUI.

This is the one place the web page can change anything, and what it changes is a row in the local
approval queue: it records a human decision. It runs and authorises nothing by itself.

Protection beyond the page token: a separate approval key, printed in the terminal that started the
GUI and never embedded in the page, must accompany every decision. Wrong keys are rate limited, and the
decider must echo the request's fingerprint so a stale page cannot approve a different command.
"""

from __future__ import annotations

import hmac
import re
import threading
import time
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from clawops.approvals import VALID_AFTER_APPROVAL_S, ApprovalError, ApprovalQueue
from clawops.config import ClawOpsConfig
from clawops.fleetview import safe_text

ID_RE = re.compile(r"^[0-9a-f]{12}$")
MAX_BAD_KEYS = 5            # wrong keys per request
MAX_ROTATIONS = 3          # after this many key changes in one session GUI approvals switch off until restart
MAX_BAD_KEYS_ALL = 30       # wrong keys across every request and every made-up id, per LOCKOUT_S
LOCKOUT_S = 60.0


class DecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str = Field(pattern=r"^(approve|deny)$")
    key: str = Field(min_length=1, max_length=64)
    fingerprint: str = Field(pattern=r"^[0-9a-f]{12}$")


def _view(config: ClawOpsConfig, a: dict[str, Any]) -> dict[str, Any]:
    # The command, scope and target are shown exactly as the queue stored them: it already checked that nothing secret is in
    # them and kept addresses readable. Masking them a second time would make two different hosts look alike and push the end
    # of a long command past the cut-off.
    return {
        "id": a["id"], "ts": a["ts"], "expires": a["expires"], "state": a["state"],
        "target": a["target_id"], "verdict": a["verdict"], "stage": safe_text(config, a["stage"], 40),
        "reason": safe_text(config, a["reason"], 240), "command": a["command"],
        "scope": a["scope"], "fingerprint": a["fingerprint"], "detail": a["detail"],
        "decided_ts": a["decided_ts"], "via": a["decided_via"],
        # Until when an approved request may be dry-run or used. The server checks it again.
        "valid_until": a["decided_ts"] + VALID_AFTER_APPROVAL_S if a["state"] == "approved" and a["decided_ts"] else None,
    }


def register(app: FastAPI, config: ClawOpsConfig, queue: ApprovalQueue, key, enabled: bool, rotate=None) -> None:
    current = key if callable(key) else (lambda: key)
    fails: list[float] = []          # session-wide: a new made-up id gives a guesser nothing, and nothing resets it
    per_request: dict[str, list[float]] = {}
    rotations: list[float] = []      # when the key was replaced; bounded so the terminal cannot be flooded
    lock = threading.Lock()

    @app.get("/api/approvals")
    def approvals_state() -> dict[str, Any]:
        return {"enabled": enabled, "pending": [_view(config, a) for a in queue.pending()],
                "recent": [_view(config, a) for a in queue.recent(15)], "ttl_s": 900}

    @app.post("/api/approvals/{approval_id}/decision")
    def decide(approval_id: str, body: DecisionRequest) -> dict[str, Any]:
        if not enabled or len(rotations) >= MAX_ROTATIONS:
            raise HTTPException(403, "Approvals from the GUI are turned off for this session.")
        if not ID_RE.match(approval_id):
            raise HTTPException(404, "No such approval request.")
        with lock:
            now = time.monotonic()
            if not hmac.compare_digest(body.key.encode(), current().encode()):
                # Only wrong keys count, and the right key is never turned away: someone spraying junk must not be
                # able to lock the operator out. With a 64-bit key the cap exists to make guessing pointless.
                fails[:] = [t for t in fails if now - t < LOCKOUT_S]
                real = {a["id"] for a in queue.pending()}
                for gone in [i for i in per_request if i not in real]:
                    del per_request[gone]                       # bounded by the number of pending requests
                mine = [t for t in (per_request.get(approval_id, []) if approval_id in real else []) if now - t < LOCKOUT_S]
                if len(fails) >= MAX_BAD_KEYS_ALL and rotate is not None:
                    if not rotations or now - rotations[-1] > LOCKOUT_S:      # at most once a window, and only so often
                        rotate()                # guessing stops paying off: the key being guessed no longer exists
                        rotations.append(now)
                        fails.clear()
                        per_request.clear()
                        if len(rotations) >= MAX_ROTATIONS:
                            raise HTTPException(403, "Approvals from the GUI are now turned off for this session (repeated guessing).")
                        raise HTTPException(429, "Too many wrong keys. A new key was printed in the terminal.")
                    raise HTTPException(429, "Too many wrong keys. Wait a minute.")
                if len(mine) >= MAX_BAD_KEYS or len(fails) >= MAX_BAD_KEYS_ALL:
                    raise HTTPException(429, "Too many wrong keys. Wait a minute.")
                fails.append(now)
                if approval_id in real:
                    per_request[approval_id] = mine + [now]
                raise HTTPException(403, "That approval key is wrong. It is printed in the terminal running the GUI.")
        try:
            done = queue.decide(approval_id, body.decision == "approve", "gui", fingerprint_prefix=body.fingerprint)
        except ApprovalError as exc:
            raise HTTPException(409, str(exc)) from exc
        return _view(config, done)
