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

from clawops.approvals import ApprovalError, ApprovalQueue
from clawops.config import ClawOpsConfig
from clawops.fleetview import safe_text

ID_RE = re.compile(r"^[0-9a-f]{12}$")
MAX_BAD_KEYS = 5
LOCKOUT_S = 60.0


class DecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str = Field(pattern=r"^(approve|deny)$")
    key: str = Field(min_length=1, max_length=64)
    fingerprint: str = Field(min_length=12, max_length=12)


def _view(config: ClawOpsConfig, a: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": a["id"], "ts": a["ts"], "expires": a["expires"], "state": a["state"],
        "target": safe_text(config, a["target_id"], 80), "verdict": a["verdict"], "stage": safe_text(config, a["stage"], 40),
        "reason": safe_text(config, a["reason"], 240), "command": safe_text(config, a["command"], 500),
        "scope": safe_text(config, a["scope"], 200), "fingerprint": a["fingerprint"],
        "decided_ts": a["decided_ts"], "via": a["decided_via"],
    }


def register(app: FastAPI, config: ClawOpsConfig, queue: ApprovalQueue, key: str, enabled: bool) -> None:
    fails: dict[str, list[float]] = {}
    lock = threading.Lock()

    @app.get("/api/approvals")
    def approvals_state() -> dict[str, Any]:
        return {"enabled": enabled, "pending": [_view(config, a) for a in queue.pending()],
                "recent": [_view(config, a) for a in queue.recent(15)], "ttl_s": 900}

    @app.post("/api/approvals/{approval_id}/decision")
    def decide(approval_id: str, body: DecisionRequest) -> dict[str, Any]:
        if not enabled:
            raise HTTPException(403, "Approvals from the GUI are turned off for this session.")
        if not ID_RE.match(approval_id):
            raise HTTPException(404, "No such approval request.")
        with lock:
            now = time.monotonic()
            # Lock per request, so guessing at one request never blocks the operator answering another.
            mine = fails[approval_id] = [t for t in fails.get(approval_id, []) if now - t < LOCKOUT_S]
            if len(mine) >= MAX_BAD_KEYS:
                raise HTTPException(429, "Too many wrong keys for this request. Wait a minute.")
            if not hmac.compare_digest(body.key.encode(), key.encode()):
                mine.append(now)
                if len(fails) > 500:
                    fails.clear()
                raise HTTPException(403, "That approval key is wrong. It is printed in the terminal running the GUI.")
        try:
            done = queue.decide(approval_id, body.decision == "approve", "gui", fingerprint_prefix=body.fingerprint)
        except ApprovalError as exc:
            raise HTTPException(409, str(exc)) from exc
        return _view(config, done)
