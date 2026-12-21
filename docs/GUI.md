# ClawCenterOPS web dashboard (`clawops gui`)

An optional, local browser dashboard for people who prefer dials, graphs and buttons to a terminal. It adds no new dependency (FastAPI and uvicorn are already required) and is off unless you run the command.

```bash
uv run clawops gui --demo        # offline synthetic fleet, reads no config or credentials
uv run clawops gui               # your configured targets, polled in the background
uv run clawops gui --no-poll     # only read the store; let `clawops collect` do the polling
```

It opens `http://127.0.0.1:8765/` (the next free port if that one is busy). Press `Ctrl+C` to stop.

| Option | Meaning |
| --- | --- |
| `--demo` | Synthetic eight-node fleet in a temporary store. Never touches the network, a host config or a secret. Scenario buttons reproduce a UPS outage, WAN2 failover, a disk fault and missing readings. |
| `--no-poll` | Do not poll from the dashboard. |
| `--llm` | Allow Tier-1 Ollama triage during polls and the optional CPU judge in the gate tester. Off by default. Ignored in demo. |
| `--no-open` | Do not open a browser tab. |
| `--no-approvals` | The page cannot approve or deny blocked commands (Discord and the terminal still can). |
| `--host`, `--port` | Loopback only (`127.0.0.1`, `localhost`, `::1`). Anything else is refused. |

## Scope

**In scope:** everything the terminal dashboard already shows, drawn visually, plus history.

| Page | What you get |
| --- | --- |
| Overview | Fleet-health donut, uplink and site-power tiles, open incidents, LLM-call counter (the zero-LLM idle path made visible), fleet health over time (stacked area), average load, six live dials (CPU, memory, hottest sensor, power, fan, UPS battery), a "needs attention" list, recent incidents and gate decisions. |
| Nodes | Card per target with health, headline reading and a sparkline. Search, filter by health, sort. Select a card for a drawer with that node's dials, per-metric history (5 min to 24 h), faults, maintenance status and a one-click inspection. |
| Activity | Incidents, gate decisions and deployments as tables. |
| Gatekeeper | Type a command, scope and allowlist, toggle WAN2 or UPS-on-battery, and see the verdict, which stage decided, the matched rules and the reason. Four presets. |
| Setup | A four-step wizard: scan your private network, choose devices, supply credential variable names, copy or download the config. Writes no file itself. See [DISCOVERY.md](DISCOVERY.md). |
| Approvals | Blocked commands waiting for a human. Approve or deny here, in Discord or with `clawops approvals`. The first answer wins. |
| Console | The same closed-grammar questions as `clawops chat` (status, check node N, storage, power, history, review) as buttons and a prompt, plus a node picker that previews `update nodes ...`. |

**Snappable panels.** The Overview is a 12-column snap grid. Press *Arrange panels* to drag any panel to a new spot or drag its bottom-right corner to resize it; panels snap to whole cells, can't overlap (neighbours are pushed down) and can't shrink below a readable minimum. Graphs redraw to fit. The arrangement is remembered in this browser only (`localStorage`, never sent to the server) and *Reset layout* restores the default. With the keyboard, focus a panel in arrange mode and use the arrow keys to move it and Shift plus the arrows to resize it. On phones the panels stack in a single column and arranging is off.

Also: light and dark themes, keyboard shortcuts (`1`-`5` pages, `r` poll now, `/` search, `Esc` closes the drawer), refresh interval control, responsive layout down to phone width, reduced-motion support, and no network request outside the page's own origin.

**Out of scope, deliberately:** anything that changes a monitored system. There is no execute, update, rollback, restart or "apply" button and no route that could back one. The gate tester classifies only. Update previews queue nothing. The one thing the page can change is a row in ClawOps's own local approval queue: it records a human's yes or no. It runs nothing. The automated tests pin the exact list of POST routes.

**Approvals.** A blocked command can be queued (`clawops gate ... --request-approval`). Anyone with the GUI, Discord or the terminal can answer; the first answer wins and every step lands in the one decision log (the Activity page and `status`). An approval is bound to the exact command, scope and target, expires, and works once. Approving does not run anything: whatever executes commands must call `clawops approvals consume` (or `ApprovalQueue.consume`) immediately before running. **This repository has no such executor yet**, so today an approval is a recorded, auditable decision for the executor to honour. In the GUI a decision needs both the page token and a separate approval key printed in the terminal that started the GUI (the key is never put in the page; wrong keys are rate limited). Discord uses the same queue through `clawops approvals approve --via discord --yes`, called by the OpenClaw skill after the user taps a button; that wiring belongs to the OpenClaw layer and has not been exercised against live Discord.

## Security model

- Binds to loopback only. There is no login, so it refuses any other address.
- Every `/api` call needs a random per-run token, delivered inside the page. Mutating calls must also be JSON and, if they carry an `Origin`, same-origin.
- The `Host` header must be a loopback name, which blocks DNS-rebinding from a malicious web page.
- Strict CSP (`default-src 'none'`, scripts and styles from self only), `X-Frame-Options: DENY`, `no-store`.
- Server text is redacted with the same scrubber as the collector, stripped of control characters, bounded in length, and only ever written to the page with `textContent`. Prompt-injection-flagged content is withheld exactly as in the TUI.
- The gate tester records only the verdict label and stage, never the command, scope or model text.
- Poll errors show the exception type only, never adapter output.

## How it is built

`clawops/gui/__init__.py` is a small FastAPI app over the existing `StateStore`, `answer()`, `CollectorEngine` and `CommandSafetyGate`. Fleet data comes from `clawops/fleetview.py`, the shared read-only view every front end uses; it calls the TUI's own health rules, and `tests/test_fleetview.py` checks the dashboard, chat and terminal agree in every demo scenario. The front end is a handful of static files in `clawops/gui/static/` (`layout.js` holds the pure panel-layout maths so it can be unit tested) (plain JavaScript, hand-drawn SVG dials and charts, no libraries, no build step). The one change to shared code is a read-only `StateStore.snapshot_history()` for the graphs.

## Testing

`tests/test_gui.py` (52 tests) covers: token, Host, Origin and content-type enforcement, security headers, the static-file whitelist, a check that the page loads nothing external and never uses markup sinks, every API route and its input limits, all six demo scenarios, redaction and control-character stripping, injection withholding, stale readings never shown as healthy, gate verdicts and what the gate records, poll locking, the background poller starting and stopping, error non-disclosure, the route list itself, and the panel layout engine (no overlaps, bounds, minimum sizes, and rejection of malformed saved layouts; that test runs when `node` is installed).

Run `uv run python -m pytest tests/test_gui.py`, or the whole gate with `uv run python tests/ci_gate.py --fast --fuzz`.

## Known limits

- History starts when the dashboard (or the collector) starts writing. `--demo` backfills about 40 minutes so the graphs are not empty.
- The 24-hour view samples whatever the store holds and is refreshed every 30 seconds.
- One browser tab per operator is the intended use. There is no multi-user access control.
- The terminal demo still uses the original node names. The GUI demo shows generic names.
