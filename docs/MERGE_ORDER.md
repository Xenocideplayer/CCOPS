# Merge order for the GUI, setup, no-simulation, approvals, settings, OS plugins and probe work

Each step is its own PR, stacked on the one before, so each can be reviewed and reverted alone. Merge in this order, retargeting each PR to `main` after the one below it lands. PRs 21 to 24 are listed by name in the first rows; each later PR's base is the branch above it.

| # | Branch | What it adds | Why here | Reviewers |
| --- | --- | --- | --- | --- |
| 1 | `feat/gui-dashboard` (PR 21) | The optional web dashboard | Everything else builds on it. Self-contained, no change to protected files. | Keebler (UX), Xenocideplayer |
| 2 | `feat/gui-setup-discovery` | Device discovery, generic targets, `clawops setup`, GUI Setup page | Needs the GUI. Adds `generic.py` outside `adapters/`, so no protected file is touched. Edits `cli.py` (Keebler). | Keebler, Xenocideplayer |
| 3 | `feat/live-no-simulation` | Simulation moved to `clawops/demo` and `sim/`; no fallback fleet; example config rewritten; shared fleet view (`fleetview.py`) | Must land after setup exists, or a fresh clone would have no way to create a config. | Keebler, Chino (config), Xenocideplayer |
| 4 | `feat/approvals-decision-log` (PR 24) | Approval queue, `clawops approvals`, GUI Approvals page, new `doctor` | Changes the GUI's read-only stance and is a security-model change, so it goes before the work that only displays more. | **Chino and Xenocideplayer must both review** |
| 5 | `feat/gui-settings-a11y` (PR 25) | GUI Settings page and accessibility suite; selectable units; OS plugins (`clawops/osinfo`, opt-in `os_info`) and the System details card | Display and read-only plugins on top of the shared view. Touches `collector.py` and `config.py` (unowned). | Keebler (UX), Xenocideplayer; Chino for the collector and config edits |
| 6 | `feat/remote-probe` (PR 26) | `clawops-probe` read-only agent for Windows, macOS and BSD; the collector now polls `remote_nodes` (probe and `clawops-node`), in parallel | Needs the OS plugins from step 5. Same address, port, token and bind rules as `clawops-node`; no change to `node_agent.py`. | **Chino and Xenocideplayer must both review** (new network listener; first polling of `remote_nodes`) |

## Needs a decision before step 4

- Nothing in this repository executes a command, so an approval is a recorded decision that an executor must check with `clawops approvals consume` before acting. Chino owns the executor and the gatekeeper: agree where `consume` is called.
- The Discord side (button tap calling `clawops approvals approve --via discord --yes`) is OpenClaw-layer work (Keebler) and has not been run against live Discord.

## Rules that still apply

No merge without an explicit "Merge PR N". No direct pushes to `main`. Fix PRs never edit locked audit tests. Any PR touching `openshell/*`, `gatekeeper.py`, `node_agent.py`, `scrubber.py`, `updater.py` or `adapters/*` needs Chino and Xenocideplayer. These six PRs touch none of those files. Step 4 changes `tui.py` (decision labels only) and `cli.py`; steps 5 and 6 change `collector.py`, `config.py`, `pyproject.toml` and, for the port 18445 wording, `discovery.py` only. `clawops/local_policy.py` already grants `GET /v1/health` to every `remote_nodes` entry, so the probe needs no policy change, but note it also grants the `clawops-node` maintenance paths, which a probe never serves (it answers 404/405).
