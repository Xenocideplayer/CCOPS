# ClawCenterOPS (CCOPS)

ClawCenterOPS brings homelab health, network failover, power state and maintenance outcomes into one place: a terminal, an optional local web dashboard, or an OpenClaw chat. The Python package and executable are called `clawops`. This operator preview is part of the DEV × OpenClaw Clawmas project.

Hardware access is read-only. Nothing in this repository powers, resets or reconfigures a server, and nothing approves or runs maintenance on its own.

## Quick start

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --frozen
uv run clawops setup      # scan your network and write config/clawops.local.yaml
uv run clawops doctor     # check that the install is ready
uv run clawops gui        # local web dashboard (or: status, tui)
```

No hardware yet? `uv run clawops gui --demo` shows a fake eight-node fleet. See [the demos below](#try-it-without-hardware).

| To do this | Read |
| --- | --- |
| Install, configure and use every command | [docs/SETUP_AND_USAGE.md](docs/SETUP_AND_USAGE.md) |
| Find devices on your network | [docs/DISCOVERY.md](docs/DISCOVERY.md) |
| Use the web dashboard | [docs/GUI.md](docs/GUI.md) |
| Monitor Windows, macOS or BSD machines | [docs/PROBE.md](docs/PROBE.md) and [docs/OS_PLUGINS.md](docs/OS_PLUGINS.md) |
| Test against real hardware | [docs/HARDWARE_TESTING.md](docs/HARDWARE_TESTING.md) and [docs/LOCAL_HARDWARE_SETUP.md](docs/LOCAL_HARDWARE_SETUP.md) |
| See what is built and what is not | [docs/FEATURES.md](docs/FEATURES.md) |
| Record the demo | [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) and the [unpublished DEV draft](docs/DEV_SUBMISSION_DRAFT.md) |

## Try it without hardware

### Browser demo

Download [console.html](openclaw/console.html) and open the file locally in a browser. It is self-contained and uses eight synthetic targets. It does not touch the CLI database, a server, credentials or a model. Refreshing the page resets all changes.

- Select **Inspect node 7** to tell an expired key and an offline peer apart from a service outage.
- Type `update nodes 1-8`, or use the checkboxes and **Preview update**. The **Attention** filter keeps the selection. If some selected targets are hidden, go back to **All** or clear the selection before previewing them.
- The four site tiles simulate changes. **Readings** withholds the uplink, controller and mesh readings: the site goes on hold and rows 4 and 7 turn unknown. Restoring readings never retries an earlier preview.
- **Activity** combines sample history and local events. **Discord preview** shows an independent sample verdict and sends nothing.

Optional UI checks need Node.js with Playwright and Chromium. Run `node openclaw/check_console.cjs`, and set `BROWSER_PATH` to use a different browser. The tests run offline at five widths.

### Terminal demo

```bash
uv run clawops chat --demo
```

The demo uses a temporary SQLite store with eight synthetic targets. It skips the host configuration, hardware, network, models and webhooks. The history is seeded for rehearsal, and you can ask in any order.

| Type | What happens |
| --- | --- |
| `status` | Show numbered targets, reading age, uplink, UPS, alerts and recent outcomes. |
| `check node 4` | Inspect current readings, including fan speed, power and temperature when available. |
| `why is node 7 critical?` | Explain the current health from measured faults, even if the question assumes the wrong status. |
| `show offline nodes` | Tell a reported offline node apart from an offline peer in Headscale. |
| `show pending updates` | Count reported updates by node and flag unavailable readings. |
| `show storage` or `show power` | Inspect disk faults, SSD wear, UPS charge and estimated runtime. |
| `update nodes 1-8` | Group the selection by review status and reason for any hold. |
| `update nodes 1,3-5` | Preview a subset. Overlaps count once. An invalid range rejects the whole request. |
| `wan`, `ups` or `disk` | Toggle simulated uplink failover, battery power or a failed disk (interactive demo only). |
| `missing` | Toggle incomplete uplink, controller and mesh readings (interactive demo only). |
| `scope` | Toggle the sample verdict between dangerous and out of scope (interactive demo only). |
| `card`, `card deny` or `card approve` | Rehearse an unsent review. Both responses preserve the block (interactive demo only). |
| `history` or `review` | Show recent decisions or the latest recorded gate verdict. |
| `quit` | Leave the session. |

Chat uses a fixed command grammar. Targets are numbered by target ID in the latest store order, excluding UniFi and UPS. If the target list changes during an interactive session, chat asks you to select again.

One-shot commands and checks:

```bash
uv run clawops chat --demo --json "update nodes 1-8"
uv run clawops chat --demo --discord-preview review
uv run pytest -q openclaw/test_operator.py tests/test_state_machine.py
```

The Discord preview prints an unsent JSON card with mentions disabled. It contains fixed labels, counts, UTC times or row numbers. Detailed sensor readings stay in a separate `details` field of the local response, which the card omits. The card never includes user input, target names, logs, approval buttons or raw commands.

## Use your own data

Leave out `--demo` to read the configured local store. Create the config with `clawops setup`, or pass `--config FILE`.

```bash
uv run clawops --config operator.yaml chat
uv run clawops --config operator.yaml status --no-poll
```

Chat never starts the collector, so a separate collector has to supply fresh snapshots. The store can create its database on first use.

**How the preview decides to hold**

- Readings older than three collection intervals, or dated in the future, are stale.
- Missing, conflicting or unhealthy site readings hold the preview.
- The console reads the UPS collector's `ups_status` and the older NUT parser's `status`. An online UPS can be charging. Battery operation, low battery and unrecognised status flags keep the preview on hold. Power stays unknown without a UPS snapshot.
- For a primary uplink, the console needs the active WAN and primary link state to match. Empty mesh counts and absent controller readings cannot establish healthy status.
- The preview checks the configured target allowlist. Hardware controllers and Headscale are observation only.
- These checks apply to the operator view only. The underlying collector can still supply defaults, so confirm any real maintenance decision independently.

**Storage and UPS detail**

The console uses the metrics present in the stored snapshots. Disk inspection understands the storage parser fields for degraded volumes, failed drives and controller battery warnings, as counts or arrays, and shows only counts. With the optional [UPS and storage adapters](https://github.com/Xenocideplayer/CCOPS/pull/7), `show storage` reports completed probes, issues and probe errors. A completed probe can still find a fault, and aggregate counts cannot identify individual drives. Both adapters are off by default. A pending count of zero means the adapter reported zero. It cannot show whether the package check ran.

## Things to know

- **Chat never queues, approves or runs maintenance.** A review label does not grant permission.
- **`tui` and the default `status` poll your configured systems** and can trigger collector webhooks. Use `status --no-poll` to read the store only. `--no-llm` only turns off model triage.
- **Keep full `status --json` and `gate` output local.** Gate history stores the verdict and stage, not the submitted text.
- **Check the canary result's `final_phase` and `committed` fields.** A deferral and a rollback can both exit with code zero.
- **The demos change only synthetic data.**

## OpenClaw sandbox simulator

The [default profile](openclaw/openclaw.json5) loads the [stored-data supervisor](openclaw/skills/clawops-supervisor/SKILL.md) with the [supervisor policy](openshell/policy.yaml). For a synthetic fleet, use the separate [simulator profile](openclaw/openclaw.simulator.json5). It loads the [simulation skill](openclaw/simulator/clawops-simulator/SKILL.md), turns off automatic provider forwarding, and uses a [dedicated OpenShell policy](openclaw/simulator-policy.yaml) with no outbound endpoints. Inference runs on the host.

Both simulator commands ignore the host configuration and never open the live database. The feed publishes a timestamp and scenario by atomic file replacement. The query builds eight synthetic targets in memory and labels the result as a simulation. **Any process that can write to the feed can forge a sample**, so use these results for rehearsal only.

### Rehearse without a gateway

Run these in one shell from the repository root, with a fresh private directory for each rehearsal:

```sh
export CLAWOPS_SIM_DIR="$(mktemp -d)"
uv run clawops sandbox-feed --once
uv run clawops sandbox-query 'check node 7'
uv run clawops sandbox-query 'update nodes 1-8'
uv run clawops sandbox-feed --once --scenario outage
uv run clawops sandbox-query 'update nodes 1-8'
uv run clawops sandbox-query review
```

Normally six rows are open for review. Row 4 is read-only, and row 7 reports an expired mesh key and an offline peer. The outage holds all six eligible rows. The review card is an unsent sample, and no request approves, queues or runs maintenance.

### Try natural language on a CPU

The optional [local router](openclaw/local_router/README.md) uses English embeddings to pick one of nine simulator queries. Use Python 3.12 to 3.14 and install `numpy`, `onnxruntime` and `tokenizers`. The one-time `fetch` downloads about 128 MiB and checks the model and tokenizer against pinned SHA-256 digests. Inference runs locally.

```sh
python3 -m venv scratch/router-env
. scratch/router-env/bin/activate
python -m pip install -r openclaw/local_router/requirements.txt .
python -m openclaw.local_router fetch
python -m openclaw.local_router demo "Why is node 7 critical?"
python -m openclaw.local_router demo --scenario outage "Update nodes 1-8"
```

The demo supplies one synthetic frame in a temporary directory. Expect an expired key and an offline peer for node 7, then a WAN2 and battery hold for the outage. These examples need no gateway or Ollama. For the OpenClaw path, follow the [isolated profile instructions](openclaw/local_router/README.md#connect-openclaw) together with the gateway steps below.

### Connect a dedicated test gateway

1. **Build the image.** From the repository root, run `podman build -t localhost/clawops-sandbox:latest -f openshell/Containerfile .` and make it available to the OpenShell runtime. Check that the OpenShell gateway and the [Ollama model](https://docs.openclaw.ai/providers/ollama) are available. The template defaults to `ollama/qwen2.5:14b`.
2. **Set up an isolated profile.** Use a fresh OpenClaw profile and session. Install the [OpenShell plugin](https://docs.openclaw.ai/gateway/openshell) and copy `openclaw/openclaw.simulator.json5` into the profile. Set `plugins.entries.openshell.config.policy` to the absolute path of `openclaw/simulator-policy.yaml`, and `skills.load.extraDirs` to an array holding the absolute path of `openclaw/simulator`. Keep Discord off, and keep host credentials and state stores outside the sandbox.
3. **Validate.** Run `openclaw config validate`, `openclaw skills info clawops-simulator --json` and `openclaw sandbox explain --json`. Check skill eligibility, OpenShell, session scope, workspace access none and elevation off. The profile allows the read and exec tools. A skill is guidance for the model, and the exec tool can run other sandbox commands, so use a disposable environment and verify enforcement separately.
4. **Provision the session.** Start the test gateway and ask for simulated fleet status. Expect an unavailable response until the feed starts. Find the matching sandbox with `openclaw sandbox list` and `openshell sandbox list`, then set `SANDBOX_NAME` in an operator terminal. Check that the effective policy has no network endpoints, then start the publisher in the foreground:

```sh
openshell policy get --full "$SANDBOX_NAME"
openshell sandbox exec --no-tty "$SANDBOX_NAME" -- clawops sandbox-feed --scenario normal
```

5. **Exercise it.** In the same agent session, ask why node 7 is critical and preview updates on nodes 1 to 8. Check the skill calls and the six reviewable rows. Stop the publisher and wait more than 45 seconds: a new request must report unavailable readings. Restart with `--scenario outage` to show both holds, then return to `normal` and send a new request to check recovery.

Run one publisher per sandbox, and give each new sandbox its own. It refreshes every 15 seconds and writes only `/sandbox/.ccops-simulation` by default. The scenarios are `normal`, `battery`, `wan2`, `outage`, `disk` and `missing`. A missing, malformed, future or expired sample fails closed. Configuration checks and a local rehearsal alone do not show live OpenShell enforcement.

## Contributing

**Everyone works on a topic branch and opens a pull request. Never push directly to `main`. Never commit raw hardware captures.**

Keep raw material in the ignored `captures/raw/`. Use synthetic data or reviewed, sanitised fixtures in Git. Check the complete staged diff and run `python tests/privacy_scan.py` before committing. Review binary files separately. Ask the [file owner](.github/CODEOWNERS) for review and follow [CONTRIBUTING.md](CONTRIBUTING.md).
