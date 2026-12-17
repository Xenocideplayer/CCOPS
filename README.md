# ClawCenterOPS (CCOPS)

ClawCenterOPS brings homelab health, network failover, power state and maintenance outcomes into one terminal. The Python package and executable are called `clawops`. This operator preview is part of the DEV × OpenClaw Clawmas project.

## Contribution rules

**Everyone works on a topic branch and opens a pull request. Never push directly to `main`. Never commit raw hardware captures.**

Keep raw material in ignored `captures/raw/`. Use synthetic data or reviewed, sanitized fixtures in Git. Check the complete staged diff and run `python tests/privacy_scan.py` before committing. Review binary files separately. Ask the [file owner](.github/CODEOWNERS) for review and follow [CONTRIBUTING.md](CONTRIBUTING.md).

## Open the browser demo

Download [console.html](openclaw/console.html) and open the file locally in a browser. It is self-contained. It uses eight synthetic targets and does not access the CLI database, a server, credentials or a model. Refreshing the page resets all changes.

Select **Inspect node 7** to distinguish an expired key and an offline peer from a service outage. Type `update nodes 1-8` or use the checkboxes and **Preview update**. The **Attention** filter keeps the selection. If some selected targets are hidden, return to **All** or clear the selection before previewing them.

The four site tiles simulate changes. Select **Readings** to withhold the uplink, controller and mesh readings. The site goes on hold and rows 4 and 7 change to unknown. Restoring readings never retries an earlier preview. The **Activity** tab combines sample history and local events. **Discord preview** shows an independent sample verdict and sends nothing.

Optional UI checks use Node.js with Playwright and Chromium installed. Run `node openclaw/check_console.cjs` and optionally set `BROWSER_PATH` to a compatible browser executable. Tests use an offline context at five widths.

## Try an offline terminal session

The operator branch depends on the Python package from the security core now on `main`. Run these commands in a combined checkout containing `pyproject.toml`, `clawops/store.py` and `clawops/cli.py`. Use Python 3.11 or newer and uv.

```bash
uv sync --frozen
uv run clawops chat --demo
```

The demo uses a temporary SQLite store with eight synthetic targets. It skips the host configuration, hardware, network, models and webhooks. The history is seeded for rehearsal. Ask in any order.

| Type | What happens |
| --- | --- |
| `status` | Show numbered targets, reading age, uplink, UPS, alerts and recent outcomes. |
| `check node 4` | Inspect current readings, including fan speed, power and temperature when available. |
| `why is node 7 critical?` | Explain the current health from measured faults, even if the question assumes the wrong status. |
| `show offline nodes` | Distinguish a reported offline node from an offline peer in Headscale. |
| `show pending updates` | Count reported updates by node and flag unavailable readings. |
| `show storage` or `show power` | Inspect disk faults, SSD wear, UPS charge and estimated runtime. |
| `update nodes 1-8` | Group the selection by review status and reason for any hold. |
| `update nodes 1,3-5` | Preview a subset. Overlaps count once. Invalid ranges reject the whole request. |
| `wan`, `ups` or `disk` | Toggle simulated uplink failover, battery power or a failed disk in the interactive demo. |
| `missing` | Toggle incomplete uplink, controller and mesh readings in the interactive demo. |
| `scope` | Toggle the sample verdict between dangerous and out of scope in the interactive demo. |
| `card`, `card deny` or `card approve` | Rehearse an unsent review in the demo. Both responses preserve the block. |
| `history` or `review` | Show recent decisions or the latest recorded gate verdict. |
| `quit` | Leave the session. |

**Chat never queues, approves or executes maintenance.** It uses a fixed command grammar. A review label does not grant permission. Numbering follows the latest store order by target ID, excluding UniFi and UPS. A changed target list in an interactive session prompts a new selection. Check the current dashboard before using a one-shot command.

```bash
uv run clawops chat --demo --json "update nodes 1-8"
uv run clawops chat --demo --discord-preview review
uv run pytest -q openclaw/test_operator.py tests/test_state_machine.py
```

The Discord preview prints an unsent JSON card with mentions disabled. It includes fixed labels, counts, UTC times or row numbers. The local response keeps detailed sensor readings in a separate `details` field which the card omits. It excludes user input, target names, logs, approval buttons and raw commands.

## Use stored data

Omit `--demo` to inspect the configured local state store. The store can initialize its database on first use. Chat never starts the collector. A separate collector must supply fresh snapshots.

```bash
uv run clawops --config operator.yaml chat
uv run clawops --config operator.yaml status --no-poll
```

Readings older than three collection intervals or dated in the future are stale. Missing, conflicting or unhealthy site readings hold the preview. The console reads the UPS collector's `ups_status` and the older NUT parser's `status`. An online UPS can be charging. Battery operation, low battery and unrecognized status flags keep the preview on hold. Power stays unknown without a UPS snapshot. For a primary uplink the console requires matching active WAN and primary link state. Empty mesh counts and absent controller readings cannot establish healthy status. These checks apply to the operator view only. The underlying collector can still supply defaults, so confirm any real maintenance decision independently. The preview checks the configured target allowlist. Hardware controllers and Headscale are observation only.

The console uses metrics that are present in the stored snapshots. Disk inspection understands the storage parser fields for degraded volumes, failed drives and controller battery warnings as counts or arrays. Only counts are displayed. With the optional [UPS and storage adapters](https://github.com/Xenocideplayer/CCOPS/pull/7), `show storage` reports completed probes, issues and probe errors. A completed probe can still find a fault. Aggregate counts cannot identify individual drives. Both adapters are disabled by default. The demo only changes synthetic data. A pending count of zero means the adapter reported zero and cannot establish whether the package check ran.

The existing `tui` and default `status` commands **poll configured systems** and can trigger collector webhooks. The `--no-llm` flag only disables model triage. Keep full `status --json` and `gate` output local. Gate history saves the verdict and stage without the submitted text. Check the canary result's `final_phase` and `committed` fields. Both a deferral and a rollback can return exit code zero.

## OpenClaw integration draft

[The template](openclaw/openclaw.json5) is for a dedicated test gateway. Review it before merging into a local configuration. Keep Discord disabled while testing.

- Build the configured image from the combined repository root with `podman build -t localhost/clawops-sandbox:latest -f openshell/Containerfile .` and make it available to the OpenShell runtime. Validating the configuration does not build or start the image.
- Follow the [OpenShell backend guide](https://docs.openclaw.ai/gateway/openshell) to install the plugin and review the effective sandbox. The policy path is relative to the gateway configuration file. Use an operator-owned policy outside agent workspaces. Verify the packaged CLI and provision a disposable, sanitized state store inside the sandbox.
- Set [skills.load.extraDirs](https://docs.openclaw.ai/tools/skills-config) to the absolute path of the reviewed skills directory. Check the [Ollama provider](https://docs.openclaw.ai/providers/ollama) and installed model before starting a session. The default remains `ollama/qwen2.5:14b`. The provider list also includes `qwen2.5:3b` for Gatekeeper.
- Check the [Discord channel settings](https://docs.openclaw.ai/channels/discord) separately. No bot token or operator is configured. Keep credentials outside Git. The collector's optional webhook is independent of this channel.

See the [two-minute recording guide](docs/DEMO_SCRIPT.md) and [unpublished DEV draft](docs/DEV_SUBMISSION_DRAFT.md).
