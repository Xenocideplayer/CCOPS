# Merge order for the GUI, setup, no-simulation and approvals work

Each step is its own PR, stacked on the one before, so each can be reviewed and reverted alone. Merge in this order, retargeting each PR to `main` after the one below it lands.

| # | Branch | What it adds | Why here | Reviewers |
| --- | --- | --- | --- | --- |
| 1 | `feat/gui-dashboard` (PR 21) | The optional web dashboard | Everything else builds on it. Self-contained, no change to protected files. | Keebler (UX), Xenocideplayer |
| 2 | `feat/gui-setup-discovery` | Device discovery, generic targets, `clawops setup`, GUI Setup page | Needs the GUI. Adds `generic.py` outside `adapters/`, so no protected file is touched. Edits `cli.py` (Keebler). | Keebler, Xenocideplayer |
| 3 | `feat/live-no-simulation` | Simulation moved to `clawops/demo` and `sim/`; no fallback fleet; example config rewritten; shared fleet view (`fleetview.py`) | Must land after setup exists, or a fresh clone would have no way to create a config. | Keebler, Chino (config), Xenocideplayer |
| 4 | `feat/approvals-decision-log` | Approval queue, `clawops approvals`, GUI Approvals page, new `doctor` | Last, because it changes the GUI's read-only stance and is a security-model change. | **Chino and Xenocideplayer must both review** |

## Needs a decision before step 4

- Nothing in this repository executes a command, so an approval is a recorded decision that an executor must check with `clawops approvals consume` before acting. Chino owns the executor and the gatekeeper: agree where `consume` is called.
- The Discord side (button tap calling `clawops approvals approve --via discord --yes`) is OpenClaw-layer work (Keebler) and has not been run against live Discord.

## Rules that still apply

No merge without an explicit "Merge PR N". No direct pushes to `main`. Fix PRs never edit locked audit tests. Any PR touching `openshell/*`, `gatekeeper.py`, `node_agent.py`, `scrubber.py`, `updater.py` or `adapters/*` needs Chino and Xenocideplayer. These four PRs touch none of those files; step 4 changes `tui.py` (decision labels only) and `cli.py`.
