# ClawCenterOPS web dashboard (`clawops gui`)

An optional, local browser dashboard for people who prefer dials, graphs and buttons to a terminal. It adds no new dependency (FastAPI and uvicorn are already required) and is off unless you run the command.

```bash
uv run clawops gui --demo        # offline synthetic fleet, reads no config or credentials
uv run clawops gui               # your configured targets, polled in the background
uv run clawops gui --no-poll     # only read the store; let `clawops collect` do the polling
```

It opens `http://127.0.0.1:8765/#t=<token>` (if 8765 is busy it tries the next 19 ports). Press `Ctrl+C` to stop. The access token is in the part after `#`, which a browser never sends over the network; the page itself does not contain it, so another program on the machine cannot just fetch the page and take it. Open the exact address printed in the terminal (opening the bare address shows a short reminder instead). The token is kept for that browser tab only and removed from the address bar.

| Option | Meaning |
| --- | --- |
| `--demo` | Synthetic eight-node fleet in a temporary store. Never touches the network, a host config or a secret. Scenario buttons reproduce UPS on battery, WAN2 failover, both at once, a disk fault and missing readings. The demo approval key is filled in for you. |
| `--no-poll` | Do not poll from the dashboard. |
| `--llm` | Allow local Ollama models: Tier-1 triage during polls, the Console's local model mode and model-drafted plans. Off by default; without it the server refuses Console model questions. Ignored in demo. The gate tester's CPU judge and the plan verifier's model review have their own switches on the page and also contact Ollama without `--llm`. |
| `--no-open` | Do not open a browser tab. |
| `--no-approvals` | The page cannot approve or deny blocked commands (`clawops approvals` in a terminal still can). |
| `--host` | Default `127.0.0.1`. Loopback only (`127.0.0.1`, `localhost`, `::1`); anything else is refused. |
| `--port` | First port to try. Default `8765`. |

## Scope

**In scope:** everything the terminal dashboard already shows, drawn visually, plus history.

| Page | What you get |
| --- | --- |
| Overview | Fleet-health donut, uplink and site-power tiles, open incidents, LLM-call counter (the zero-LLM idle path made visible), fleet health over time (stacked area), average load, six live dials (CPU, memory, hottest sensor, power, fan, UPS battery), a "needs attention" list, recent incidents and gate decisions. |
| Nodes | Card per physical host (automatically grouping sibling targets such as `pve` + `pve-node`) with health, headline reading and sparkline. Search, filter by health, sort. Select a card for a slide-over drawer with a linked-target switcher, live dials, Proxmox VMs/LXCs/storage/ZFS and detected USB UPS facts in System details, per-metric history (5 min to 24 h), faults and one-click inspection. |
| Activity | Incidents, gate decisions and deployments as tables. |
| Gatekeeper | Three verification panels that never run anything. (1) Type a command, scope and allowlist, toggle WAN2 or UPS-on-battery, and see the verdict, which stage decided, the matched rules and the reason. A blocked command can be queued for approval after you choose its target; without a target the server refuses. (2) A plan verifier (package oracle, 3B and 14B review), whose plans can be queued once every check passes. (3) A cleanup preview. |
| Setup | A four-step wizard: scan your private network (plus optional UniFi gateway and Proxmox cluster correlation), choose devices, supply credential variable names, copy or download the config. Writes no file itself. See [DISCOVERY.md](DISCOVERY.md). |
| Approvals | Blocked commands and verified plans waiting for a human. A plan is shown complete, with the verifier's warnings. Approve or deny here or with `clawops approvals`. The first answer wins. Approved items have a **Run dry-run check** button, see *Dry-run check* below. |
| Console | The same closed-grammar questions as `clawops chat` (status, check node N, storage, power, history, review) as buttons and a prompt, plus a node picker that previews `update nodes ...`, and **Plan & verify**, see *Plan & verify* below. With `--llm` there is also a model mode for free-form questions, see *Console model mode* below. |

**Snappable panels.** The Overview is a 12-column snap grid. Press *Arrange panels* to drag any panel to a new spot or drag its bottom-right corner to resize it; panels snap to whole cells, can't overlap (neighbours are pushed down) and can't shrink below a readable minimum. Graphs redraw to fit. The arrangement is remembered in this browser only (`localStorage`, never sent to the server) and *Reset layout* restores the default. With the keyboard, focus a panel in arrange mode and use the arrow keys to move it and Shift plus the arrows to resize it. On phones the panels stack in a single column and arranging is off.

Also: light and dark themes, keyboard shortcuts (`1`-`8` pages, `r` poll now, `/` search on Nodes, `?` lists the shortcuts, `Esc` closes the drawer), refresh interval control, responsive layout down to phone width, reduced-motion support, and no network request outside the page's own origin.

**Out of scope, deliberately:** anything that changes a monitored system. There is no live execute, update, rollback, restart or "apply" button and no route that could back one. The gate tester and the plan verifier never run anything; they classify, and on request add a row to the approval queue. Update previews queue nothing. The one thing the page can change is a row in ClawOps's own local approval queue: it records a human's yes or no. The only requests it makes to a node's maintenance endpoints are the dry-run checks described below. The automated tests pin the exact list of POST routes.

**Console model mode.** Only when the GUI was started with `--llm`. A free-form question is sent to the Tier-2 model (`ollama.tier2_model`, a 14B by default) at the address in `ollama.url` of your config, together with the current readings of up to 24 nodes: site uplink and power state, node numbers, names, sources, health, maintenance state, summaries, readings, faults and facts (such as VM names). All of it is scrubbed and fenced as untrusted data. For a node flagged for prompt injection only its number, health and numeric readings are sent. If `ollama.url` is another machine, this data goes to that machine. The answer is text only; nothing is run or queued. The buttons and the deterministic questions never use the model.

**Plan & verify.** The Console button drafts a plan for a request, runs the plan verifier on it and, if every check passes, offers to queue it. Nothing is executed.

- *Network calls.* Clicking it, or asking a question in model mode, sends `GET /v1/health` to up to six configured remote nodes with their `token_env` token; a "why is it failing" question that names an allowlisted service also sends `GET /v1/diagnose`. In model mode the readings and those answers go to `ollama.url`. Drafting with the model needs `--llm`. The demo contacts nothing.
- *Prompt injection.* A node whose stored reading is flagged for prompt injection is not asked. Answers and log lines that trip the same detector are withheld, and the decision tree shows a `SECURITY` note.
- *Nothing is substituted.* A change is read as an action, the names after it, and the machines after "on", "in", "to", "at" or "across"; each name stays with its own machine, so `install jq on web and htop on db` is two separate installs. A machine that is only mentioned is not a target. Every word must fit that form: words like "not", "only", "because", "if" or "with", an unknown machine, or any other change (upgrade, remove, stop, add ...) stop the request before a model is asked, and the answer names what was not understood. Every requested package is checked before anything is drafted, and one bad name stops the request. A drafted plan is compared with the request by action, name and machine: one that leaves out something you asked for, or has any other changing step, is held. A question such as `why is web degraded` can only give read-only steps. The check does not read the wording of a step, which the reviewers and the approver see. Without a usable model draft a built-in one is used only if it can do exactly what was asked, and a service must be in that node's reported allowlist (or, if the node did not answer, in `allowlisted_services` of your config). Otherwise the answer is "Could not draft a plan" with the reason. Write requests like `install jq on web` or `restart nginx on web`.
- *Retries.* The model gets at most three attempts. Its earlier draft and the reviewers' wording are given back only inside a random-tagged fence as untrusted data; the instructions contain fixed problem codes only.

**Plan fields.** Each step has `step_id`, `action_type`, `target`, `description`, `rollback_plan` and optional `packages` and `connects_to`. `restart_service` steps name the unit in `service`, and `cleanup` steps list `cleanup_actions` (`journal_vacuum`, `pkg_cache`, `tmp_prune`, `docker_dangling`). A step without them can still be approved, but the approver is told that it cannot be dry-run.

**Dry-run check.** For 15 minutes after a request is approved, its **Run dry-run check** button asks the node agents what they would do.

- *What is sent.* The typed steps stored with the approval, one `POST /v1/maintenance/restart`, `install` or `cleanup` per action, always with `dry_run: true` (cleanup uses a 7-day age limit). Each step goes only to the remote node whose name is exactly the step's target. A blocked command is dry-run only if the whole command is one plain `systemctl restart UNIT` or a one-package `apt`, `apt-get`, `dnf` or `apk` install. Wording is never interpreted. Everything else is listed as **NOT dry-run** with the reason, including steps with no node agent, steps of another type and anything over 40 requests.
- *What it may claim.* An action counts as a confirmed dry-run only when the node answers HTTP 200 with `dry_run` exactly `true`. A missing value, a timeout or a server error (HTTP 5xx) is "unconfirmed", with the node's own words, because the node may have started on the request. A refusal (HTTP 4xx) or a node that cannot be reached is "did not run". An answer that says something was done, or that a node only gives after trying the real action (such as "restart failed"), raises a warning to check that machine and stops the check. Only the demo simulates answers.
- *It does not use the approval up.* The check can be repeated within the 15 minutes and is logged as `dry_run_checked`, with how many requests were sent and confirmed. `used` is only written when an executor consumes the approval.
- *The token.* The GUI process needs the variable named in the node's `maintenance_token_env` (or `token_env` if the node has no separate one). That token can authorise live changes, so it is sent only over https with `verify_tls: true`, or to a loopback or tailnet address (100.64.0.0/10 or the Tailscale IPv6 range; a tailnet name does not count). `allow_insecure_maintenance: true` on the node accepts the risk of any other connection.

**Approvals.** A blocked command can be queued from the Gatekeeper page or with `clawops gate ... --request-approval`. On the page you must choose the target the command is for. Anyone with the GUI (and its approval key) or a terminal on this machine can answer; the first answer wins and every step lands in the one decision log (the Activity page and `status`). An approval is bound to the exact command, scope and target, expires 15 minutes after the decision, and works once: an executor uses it up, a dry-run check does not. A verified plan is bound to a SHA-256 of its complete contents, which are stored with the approval, and the whole plan is shown with its warnings and what the model reviewers said and recommended. The "External AI" switch asks for the 14B review but is not written into the plan, so the approval matches the plan exactly as pasted. A plan that cannot be shown in full and exactly (a line break or several spaces in a row inside a field, a secret-like value, non-ASCII characters, or too long) is refused. Approving does not run anything: whatever executes commands must call `clawops approvals consume` (or `ApprovalQueue.consume`) immediately before running. **This repository has no such executor yet**, so today an approval is a recorded, auditable decision for the executor to honour. In the GUI a decision needs both the page token and a separate approval key printed in the terminal that started the GUI (the key is never put in the page, except in `--demo`; wrong keys are rate limited). **Discord approvals are not wired up.** `clawops approvals approve|deny` accepts `--via discord --yes` so that a future Discord integration can record where a decision came from, but nothing in this repository calls it: the shipped OpenClaw skill (`openclaw/skills/clawops-supervisor/SKILL.md`) tells the agent never to approve a request, and the Discord channel in `openclaw/openclaw.json5` is disabled. Who may press an approve button, and how that reaches the CLI, is still to be designed.

## Security model

- Binds to loopback only. There is no login, so it refuses any other address.
- Every `/api` call needs a random per-run token, delivered in the `#t=` part of the address printed in the terminal (never inside the page). Mutating calls must also be JSON and, if they carry an `Origin`, same-origin.
- The `Host` header must be a loopback name, which blocks DNS-rebinding from a malicious web page.
- Strict CSP (`default-src 'none'`, scripts and styles from self only), `X-Frame-Options: DENY`, `no-store`.
- Server text is redacted with the same scrubber as the collector, stripped of control characters, bounded in length, and only ever written to the page with `textContent`. Prompt-injection-flagged content is withheld exactly as in the TUI.
- The gate tester records only the verdict label and stage, never the command, scope or model text.
- Poll errors show the exception type only, never adapter output.

## How it is built

`clawops/gui/__init__.py` is a small FastAPI app over the existing `StateStore`, `answer()`, `CollectorEngine` and `CommandSafetyGate`. Fleet data comes from `clawops/fleetview.py`, the shared read-only view every front end uses; it calls the TUI's own health rules, and `tests/test_fleetview.py` checks the dashboard, chat and terminal agree in every demo scenario. The front end is a handful of static files in `clawops/gui/static/` (`layout.js` holds the pure panel-layout maths so it can be unit tested) (plain JavaScript, hand-drawn SVG dials and charts, no libraries, no build step). The dashboard's own addition to shared code is a read-only `StateStore.snapshot_history()` for the graphs.

## Testing

`tests/test_gui.py` (58 tests) covers: token, Host, Origin and content-type enforcement, security headers, the static-file whitelist, a check that the page loads nothing external and never uses markup sinks, every API route and its input limits, all six demo scenarios, redaction and control-character stripping, injection withholding, stale readings never shown as healthy, gate verdicts and what the gate records, poll locking, the background poller starting and stopping, error non-disclosure, the route list itself, and the panel layout engine (no overlaps, bounds, minimum sizes, and rejection of malformed saved layouts; that test runs when `node` is installed), and the Setup page routes. The Approvals page and its key handling are tested in `tests/test_approvals.py`, settings and accessibility in `tests/test_gui_settings.py`, plan drafting in `tests/test_pr46_planning.py` and the dry-run check in `tests/test_pr46_dryrun.py`.

Run `uv run python -m pytest tests/test_gui.py`, or the whole gate with `uv run python tests/ci_gate.py --fast --fuzz`.

## Settings and accessibility

The Settings page (key `8`) keeps its choices in this browser only (`localStorage`). They are never sent to the server, and there is no settings API.

| Group | Options |
| --- | --- |
| Appearance | Theme (match device, dark, light), spacing (comfortable or compact), text and interface size 90% to 175%. |
| Accessibility | High contrast (also switches on if your device asks for more contrast), colour-blind safe status, thick keyboard focus outline, reduced motion, screen reader announcements, single-key shortcuts on or off. |
| Units and time | Temperature (°C or °F), memory and disk sizes (1024-based KiB/GiB or 1000-based kB/GB), power (W, kW or BTU per hour), durations (3d 4h, 3 days 4 hours, or hours), number format (match device, 1,234.5, 1.234,5, 1 234,5), and 24-hour, 12-hour or UTC clocks. Applies to dials, graphs, readings and the System details card. |
| Behaviour | Refresh interval, start page, hide the end of IP addresses for screen sharing. |

Also: Copy, paste-to-apply and reset for all settings at once (invalid pasted text changes nothing).

**System details.** A node's detail panel shows a System details card when its source sends typed facts: the machine ClawOps runs on (`os_info`, [OS_PLUGINS.md](OS_PLUGINS.md)) or a machine running `clawops-probe` ([PROBE.md](PROBE.md)). Values are re-validated before they are shown.

What the page does for accessibility, all covered by `tests/test_gui_settings.py`:

- Status is never colour alone: every status shows a word, and with colour-blind safe on, a distinct shape (circle, triangle, diamond) in a blue, orange and red-orange palette.
- Text and key non-text colours are checked against WCAG ratios in both themes (7:1 body text, 4.5:1 secondary text, 3:1 status colours).
- Skip link, landmarks, one `h1`, labelled controls, named dialogs. Dialogs (node detail, shortcut list with `?`) trap focus and give it back to where it came from; `Esc` closes them.
- Polite live regions announce page changes and nodes that change health, without moving focus.
- Respects `prefers-reduced-motion`, `prefers-contrast`, `forced-colors` and touch-sized targets on coarse pointers; pinch zoom is never disabled.

Not tested here: a real screen reader (NVDA, VoiceOver, Orca) and real assistive switch hardware. Please try one before you rely on it.

## Known limits

- History starts when the dashboard (or the collector) starts writing. `--demo` backfills about 40 minutes so the graphs are not empty.
- The 24-hour view samples whatever the store holds and is refreshed every 30 seconds.
- One browser tab per operator is the intended use. There is no multi-user access control.
- The terminal demo still uses the original node names. The GUI demo shows generic names.

## Security notes

- The access token is in the `#t=` part of the address printed in the terminal, never in the page. The browser is started on a private temporary file that leads to that address, so the token is not on a command line other users can see; the file is deleted when the GUI stops. If your browser cannot open files from the temporary folder (some sandboxed packages), paste the printed address yourself.
- The approval key is 64 random bits. Five wrong keys for one request, or 30 across all requests, within a minute are answered with "wait a minute". At 30 the key is also replaced (at most once a minute) and the new one is printed in the terminal, so guessing gains nothing. The rate limit never refuses the right key, but after the third replacement GUI approvals switch off until the GUI is restarted; use `clawops approvals` in the terminal then.
- A command, scope or target that contains a secret-like value, a service tag, one of your configured redaction literals or hidden characters cannot be queued for approval, because the person approving would not see all of it. Addresses are allowed and are shown in full, so two commands for different hosts never look alike; a command that would be shown cut short is refused. The approval page shows exactly what the queue stored, with nothing masked or cut a second time. The page also ignores the "mask addresses" and unit settings for this text, keeps runs of spaces, and always draws it left to right. Characters that print as nothing (zero-width, blank fillers, escape sequences) are refused, and so is any character outside ASCII, because right-to-left letters reorder a command on screen and lookalike letters spell a different name. A repeated request for a command already waiting shares that request, but a stronger verdict (`dangerous`) replaces a milder one. Denying a command also withdraws any earlier, unused approval of the same command.
- Collector alerts go to Discord only when the optional `CLAWOPS_DISCORD_WEBHOOK` is set and only for escalated incidents. The same alert is posted at most once per half hour while it stays the same; a prompt-injection alert is never held back. Text that came from a device or a model is posted as plain text, with no links, formatting or mentions.
