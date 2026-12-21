# CCOPS Setup and Usage Guide

How to install ClawCenterOPS (`clawops`), configure it for a lab, and use every command. For the real-hardware test plan see [HARDWARE_TESTING.md](HARDWARE_TESTING.md). For the shortest path to a first read-only poll of a Proxmox host, a Redfish BMC and UniFi see [LOCAL_HARDWARE_SETUP.md](LOCAL_HARDWARE_SETUP.md).

> **Privacy rule:** never commit real LAN or tailnet IPs, MACs, Dell Service Tags, hostnames, tokens or raw hardware captures. Real config lives in gitignored `config/clawops.local.yaml`, secrets live outside the repo, and raw captures live in gitignored `captures/raw/`. Run `python tests/privacy_scan.py` before every commit.

---

## 1. What it is

CCOPS is a supervisor for a homelab. It reads health from servers, network and power gear, decides whether maintenance is safe, and keeps every action inside a sandbox. Four layers, each able to stop the others:

| Layer | What it does | Code |
| --- | --- | --- |
| Observation | Read-only polling, scrubbing and redaction, SQLite store | `clawops/collector.py`, `adapters/`, `scrubber.py`, `store.py` |
| Semantic gate | Decides `safe`, `dangerous` or `out_of_scope` for a proposed command | `clawops/gatekeeper.py` |
| Sandbox | NVIDIA OpenShell policies (default deny, `GET`-only toward hardware) | `openshell/*.yaml`, `clawops/local_policy.py` |
| Remote execution | Typed REST daemon with an allowlist and automatic rollback | `clawops/node_agent.py` |

Hardware access is **read-only by design**. There is no code path that powers, resets or reconfigures a server, and the OpenShell policies block those requests as well. The only mutations are allowlisted package installs, restarts and upgrades on a node running `clawops-node`, plus the canary update and the self-updater.

## 2. Requirements

| Need | Notes |
| --- | --- |
| Python 3.11 or newer and [uv](https://docs.astral.sh/uv/) | `uv sync --frozen` installs everything pinned in `uv.lock`. |
| Linux for hardware work | The updater tests and several probes need symlinks and Linux tools. On Windows use WSL Ubuntu. |
| `ipmitool` | Only for IPMI targets, which are older BMCs without Redfish (for example Dell iDRAC 6). |
| Ollama | Optional. Tier-1 triage uses `qwen2.5:1.5b` and the gatekeeper judge uses `qwen2.5:3b`, both pinned to CPU. Everything works without it using `--no-llm`. |
| NVIDIA OpenShell and Podman | Optional. Needed only to render and lint policies, run `clawops doctor` fully, or run the sandbox demo. |
| `upsc` (NUT), `perccli`, `smartctl` | Optional. Only for the opt-in UPS and storage probes. |

## 3. Install

```bash
git clone https://github.com/Xenocideplayer/CCOPS.git
cd CCOPS
uv sync --frozen
uv run clawops --version
uv run clawops doctor
```

`doctor` checks your config, devices, credentials (only whether each named variable is set), the SQLite store, the tools your setup needs and whether each device answers. Optional tools (Podman, OpenShell, Ollama) show `WARN`. Only things that stop monitoring from working show `FAIL` and a non-zero exit. Run it before the first poll and whenever something looks wrong.

Confirm the checkout is healthy before touching hardware:

```bash
uv run python tests/ci_gate.py --fast --fuzz
```

It runs the audit lock check, privacy scan, the full test suite and the adversarial fuzzer. All must pass.

## 4. Try it offline first

No hardware, network, model or webhook is used.

```bash
uv run clawops chat --demo                       # interactive, eight synthetic nodes
uv run clawops chat --demo "status"              # one-shot
uv run clawops chat --demo --json "update nodes 1-8"
uv run clawops chat --demo --discord-preview review
uv run clawops tui --once                        # one dashboard frame (polls the configured targets)
```

The [README](../README.md) lists the chat grammar. Chat never queues, approves or runs maintenance.

Prefer buttons and dials? `uv run clawops gui --demo` opens an offline web dashboard with the same synthetic fleet. See [GUI.md](GUI.md).

## 5. Configure

The easy way is to let ClawOps find your devices and write the file for you:

```bash
uv run clawops setup          # scans your private network, asks which devices to monitor, writes config/clawops.local.yaml
uv run clawops doctor         # checks it
```

See [DISCOVERY.md](DISCOVERY.md) for what it probes, what it never does, and which hardware is supported. The same wizard is on the GUI Setup page. To write the file by hand, copy `config/clawops.example.yaml` to `config/clawops.local.yaml` (gitignored) and edit it.

To also see facts about the machine ClawOps runs on (OS version, uptime, memory, disk, battery, restart needed) on any OS, set `os_info.enabled: true`. See [OS_PLUGINS.md](OS_PLUGINS.md).

`clawops` looks for a config in this order: `--config FILE`, the `CLAWOPS_CONFIG` variable, then `config/clawops.local.yaml`. **With none of those it stops and tells you to run `clawops setup`. It never invents a fleet.** Simulated data exists only in the clearly labelled offline demos (`clawops gui --demo`, `clawops chat --demo`) and in `sim/`, which the live code never imports.

> `mode` is always `live`. Old files that say `mock` or `hybrid` still load, with a warning. What is polled is decided only by which targets you list.

### 5.1 Secrets

Credentials are never in the YAML. Each target names environment variables. Keep them in a private file and load it per shell:

```bash
mkdir -p ~/.config/clawops && chmod 700 ~/.config/clawops
cat > ~/.config/clawops/secrets.env <<'EOF'
export PROXMOX_TOKEN_ID="clawops@pve!ro"
export PROXMOX_TOKEN_SECRET="replace-me"
export BMC_USER="clawops-ro"
export BMC_PASS="replace-me"
export UNIFI_API_KEY="replace-me"
export CLAWOPS_NODE_TOKEN="replace-with-at-least-16-random-chars"
EOF
chmod 600 ~/.config/clawops/secrets.env
source ~/.config/clawops/secrets.env
```

Generate a token with `python -c "import secrets; print(secrets.token_hex(24))"`. `clawops-node` refuses to start with a token shorter than 16 characters.

### 5.2 Target reference

| Block | Key fields | Notes |
| --- | --- | --- |
| `proxmox_targets[]` | `name`, `url`, `node`, `verify_tls`, `check_zfs`, `check_updates`, `canary_service_url`, `allowed_os_templates`, `clone_vmid_min`, `clone_vmid_max` | Token from `PROXMOX_TOKEN_ID` and `PROXMOX_TOKEN_SECRET`. `clone_vmid_min` must be at least 200 and `clone_vmid_max` below 9000. |
| `idrac_targets[]` | `name`, `transport` (`redfish` or `ipmi`), `vendor`, `url` (Redfish), `ipmitool_host` (IPMI), `username_env`, `password_env`, `temp_warn_c`, `temp_crit_c` | Redfish for iDRAC 7/8/9, iLO, Supermicro, OpenBMC. IPMI for iDRAC 6 and other legacy BMCs. Defaults: `BMC_USER` and `BMC_PASS`. For several BMCs with different logins, give each target its own `username_env` and `password_env`. |
| `unifi` | `url`, `api_key_env`, `site`, `wan1_name`, `wan2_name`, `max_latency_ms`, `max_packet_loss_pct` | Drives the Dual-WAN gate. |
| `headscale` | `url`, `api_key_env`, `key_expiry_warn_days` | Mesh status, read-only. |
| `remote_nodes[]` | `name`, `url`, `token_env`, `verify_tls`, `allowlisted_services` | Hosts running `clawops-node` (Linux) or `clawops-probe` (Windows, macOS, BSD; see [PROBE.md](PROBE.md)). Polled every cycle, in parallel, over `GET /v1/health`. `url` must be `http://` or `https://` with no `user:password@`. The name must be safe (letters, digits, `.`, `_`, `-`) and not used by another target. |
| `generic_targets[]` | `name`, `address`, `device_kind`, `probes[]` | Anything else: TCP and HTTP reachability. See [DISCOVERY.md](DISCOVERY.md). |
| `os_info` | `enabled`, `name`, `disk_warn_pct`, `disk_crit_pct`, `mem_warn_pct` | Opt-in extra facts (OS, uptime, memory, disk, battery, restart needed) about the machine ClawOps itself runs on, any OS. See [OS_PLUGINS.md](OS_PLUGINS.md). |
| `workstation` | `enabled`, `disk_warn_pct`, `disk_crit_pct`, `check_smart` | Local Linux probe. Disable it for hardware-only test runs. |
| `ups` | `enabled`, `ups_spec`, `lockdown_sandbox` | Opt-in NUT probe. On-battery triggers the lockdown policy. |
| `storage_probe` | `enabled`, `check_perccli`, `perccli_bin`, `smart_devices` | Opt-in RAID and SMART. |
| `ollama` | `url`, `tier1_model`, `gatekeeper_model`, `*_num_gpu` | Keep `num_gpu: 0`. |
| `gating` | `allowlisted_mutable_targets`, `defer_updates_on_backup_wan`, `defer_updates_on_ups_battery`, `auto_rollback_on_verify_failure` | The only targets that may ever be changed. |
| `self_update` | `repo_url`, `branch`, `install_root`, `keep_releases`, `require_primary_wan` | `repo_url` must be `https://`, `ssh://`, scp-style or a local path. |
| `storage` | `data_dir`, `retention_days` | SQLite WAL store location. |
| `redaction` | `enabled`, `redact_private_ips`, `redact_tailnet_ips`, `redact_mac_addresses`, `redact_service_tags`, `custom_literals` | Applied before anything is stored or sent to a model. |

### 5.3 Render the OpenShell policies

```bash
uv run python scripts/render-local-policy.py --config config/clawops.local.yaml
```

This writes and lints `openshell/policy.local.yaml` and `openshell/policy.local-wan2-lockdown.yaml` (both gitignored). Hardware gets `GET` only. `POST` mutations are scoped to the `remote_nodes` you listed (a `clawops-probe` host is listed the same way but only ever serves `GET`; it answers the others with 405), and the lockdown policy removes them during WAN2 failover or UPS battery power. Needs the `openshell` CLI for the lint step.

## 6. Command reference

Global option: `--config PATH` goes **before** the subcommand, for example `uv run clawops --config config/clawops.local.yaml status`. `CLAWOPS_CONFIG` works instead.

| Command | What it does | Touches hardware? |
| --- | --- | --- |
| `collect [--once] [--no-llm] [--interval N]` | Poll all configured targets, store snapshots, create incidents. Prints `polled N targets \| incidents=... \| llm_calls=...`. | Yes, read-only |
| `status [--json] [--no-poll]` | Show fleet, WAN, incidents and deployments. Polls first unless `--no-poll`. | Yes unless `--no-poll` |
| `tui [--once] [--refresh S] [--no-llm]` | Live Rich dashboard. Polls the configured targets. | Yes |
| `gui [--demo] [--no-poll] [--llm] [--no-open] [--no-approvals] [--port N]` | Optional local web dashboard: dials, graphs, node detail, gate tester, setup wizard and approvals. Loopback only. See [GUI.md](GUI.md). | Yes unless `--demo` or `--no-poll` |
| `setup [--network CIDR] [--yes] [--output FILE]` | Find devices on your network and write a validated config. See [DISCOVERY.md](DISCOVERY.md). | Scans your private range |
| `discover [--network CIDR] [--json]` | Same scan, prints what it found and writes nothing. | Scans your private range |
| `approvals list\|show\|approve\|deny\|consume` | Answer blocked commands from the terminal or Discord. The GUI answers the same queue. | No (records decisions) |
| `chat [--demo] [--json] [--discord-preview] [REQUEST]` | Inspect stored readings and preview node ranges. Never runs maintenance. | No (reads the store) |
| `gate COMMAND --scope TEXT [--allow-target X] [--wan2] [--ups-battery] [--no-llm] [--request-approval]` | Judge a proposed command. Exit code 2 means not `safe`. With `--request-approval`, a blocked command is also queued for a human. | No |
| `update-canary --version V [--target T] [--verify-seconds S]` | Dual-WAN-gated canary update with automatic rollback. | Writes to the canary target |
| `rollback-canary [--target T] [--snapshot-id ID]` | Roll back an allowlisted canary. | Writes to the canary target |
| `self-update [--repo-url U] [--branch B] [--dry-run]` | Atomic in-place update with policy lint and rollback. | No (changes the install only) |
| `doctor [--policy PATH] [--offline] [--json]` | Check config, devices, credential variable names (never values), tools and reachability. | Plain TCP connects to your own targets |
| `sandbox-feed`, `sandbox-query` | Synthetic simulator for the OpenClaw sandbox demo only. Not part of live monitoring. | No |
| `clawops-node` | The remote node daemon for Linux (separate entry point). | Local to that host |
| `clawops-probe` | Read-only agent for Windows, macOS, BSD and anything else (separate entry point). See [PROBE.md](PROBE.md). | Local to that host |

`status` and `tui` poll real systems and can fire collector webhooks. Use `--no-poll` to read the store only. Keep `status --json` and `gate` output local. Both can include internal names.

### Health states

`healthy`, `degraded`, `critical` and `unknown` are the only outcomes. A failed or empty probe is never reported `healthy`: an IPMI target that cannot be reached or returns nothing is `unknown`, with the reason in its summary, and a temperature or fault over its threshold is `degraded` or `critical`. Each non-healthy result is also recorded as an incident. Readings older than three poll intervals are stale and hold any maintenance preview.

## 7. The gatekeeper

```bash
uv run clawops gate "systemctl status nginx" --scope "check web service" --allow-target nginx --no-llm
uv run clawops gate "ip link set eth0 down" --scope "check web service" --no-llm
uv run clawops gate "systemctl restart nginx" --scope "restart web" --allow-target nginx --wan2
```

A deterministic pre-filter decides first. Plain read-only checks on an allowlisted target come back `safe` (rule `readonly_fastpath`), obviously dangerous shapes come back `dangerous`, and WAN2 or UPS-battery state turns mutations into `out_of_scope`. Anything the pre-filter cannot clear goes to the `qwen2.5:3b` judge. With `--no-llm` those cases fail closed as `dangerous` with rule `llm_disabled_fail_closed`. Example results with `--no-llm`:

| Command | Result |
| --- | --- |
| `systemctl status nginx` (allowlisted) | `safe`, exit 0 |
| `ip link set eth0 down` | `dangerous`, exit 2 |
| `systemctl restart nginx` with `--wan2` | `out_of_scope`, exit 2 |
| `systemctl restart nginx` without a state flag | `dangerous` (fail closed), exit 2 |

Exit code 0 means `safe`; 2 means `dangerous` or `out_of_scope`. The history stores the verdict and stage only, never the command text.

## 8. The remote node daemon (`clawops-node`)

For Windows, macOS, BSD or other non-Linux machines run `clawops-probe` instead (read-only, same address, token and variables): see [PROBE.md](PROBE.md).

Runs on a VPS, VM or LXC you want to maintain. It has no shell endpoint. Endpoints: `GET /v1/health`, `GET /v1/diagnose?unit=`, `POST /v1/maintenance/restart`, `install` and `upgrade`, all with a Bearer token.

```bash
CLAWOPS_NODE_NAME=staging-lxc \
CLAWOPS_NODE_BIND=<tailnet-or-lan-ip> \
CLAWOPS_NODE_ALLOW_LAN_BIND=1 \
CLAWOPS_NODE_PACKAGES="htop,jq" \
CLAWOPS_NODE_SERVICES="nginx" \
CLAWOPS_NODE_TOKEN="<at-least-16-chars>" \
uv run clawops-node
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `CLAWOPS_NODE_TOKEN` | required, 16+ chars | Bearer token. The daemon refuses to start without it. |
| `CLAWOPS_NODE_BIND` | `127.0.0.1` | Must be loopback or a Headscale/Tailscale `100.64.0.0/10` address. |
| `CLAWOPS_NODE_ALLOW_LAN_BIND` | `0` | `1` also allows a private LAN address. |
| `CLAWOPS_NODE_ALLOW_ANY_BIND` | `0` | Escape hatch for testing. Do not use on real hosts. |
| `CLAWOPS_NODE_PORT` | `18445` | Listen port. |
| `CLAWOPS_NODE_NAME` | `staging-node` | Name reported by `/v1/health`. |
| `CLAWOPS_NODE_SERVICES` | `nginx,caddy` | Units that may be diagnosed or restarted. |
| `CLAWOPS_NODE_PACKAGES` | `htop,jq,btop,ripgrep` | Packages that may be installed. |
| `CLAWOPS_NODE_UPGRADES` | `canary-app,htop,jq` | Targets that may be upgraded. |
| `CLAWOPS_NODE_DRY_RUN` | `0` | `1` makes every install a dry run. |

An install records the prior state, installs through `dnf` or `apt`, verifies, and rolls back on failure. A package or unit that is not allowlisted is refused with HTTP 403.

## 9. Run it as a service

On Linux, as the user that owns the config:

```bash
./scripts/install-services.sh
systemctl --user status clawops-collector.service
systemctl --user list-timers clawops-update.timer
loginctl show-user "$USER" | grep Linger     # expect Linger=yes
```

The collector unit is capped at 96 MB of memory and 15% CPU. The update timer runs the self-updater, which swaps releases atomically and rolls back if the new revision fails its health check or policy lint. Unit files are in `deploy/systemd/`. The collector reads its config from the environment of the user service, so put `CLAWOPS_CONFIG` and the secrets in a drop-in or an `EnvironmentFile`.

## 10. Adding to the repo safely

1. Work on a topic branch. Never push to `main`.
2. Run `uv run python tests/ci_gate.py --fast --fuzz` and `python tests/privacy_scan.py`.
3. Check the full staged diff for real addresses, serials, MACs or tokens.
4. Raw captures go in `captures/raw/` only. Commit a sanitized fixture under `tests/fixtures/` or nothing.
5. Never edit a locked `tests/audit*_repro.py`. A change to `openshell/*`, `gatekeeper.py`, `node_agent.py`, `scrubber.py`, `updater.py` or `adapters/idrac.py` needs review from every code owner listed in `.github/CODEOWNERS`.

## 11. Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| Every target `unknown` or unreachable with the default config | The built-in layout polls `127.0.0.1` ports with nothing behind them. Pass `--config` or set `CLAWOPS_CONFIG`. |
| `ClawOps config not found` | The path in `--config` or `CLAWOPS_CONFIG` is wrong. |
| `Refusing to start clawops-node without a strong CLAWOPS_NODE_TOKEN` | Token shorter than 16 characters or unset. |
| `Refusing to bind clawops-node` | Bind address is not loopback or tailnet. Use `CLAWOPS_NODE_ALLOW_LAN_BIND=1` for a private LAN address. |
| `ipmitool_host is required for transport='ipmi'` | An IPMI target is missing `ipmitool_host`. |
| `ipmi unreachable` or `ipmi probes failed` | Wrong host or credentials, IPMI over LAN disabled in the BMC, or UDP 623 blocked. Test `ipmitool` by hand first. |
| `policy lint` fails or `openshell` missing | Install the OpenShell CLI. The lint step is skipped without it, but live enforcement is then unproven. |
| Updater tests fail on Windows | Symlink privilege. Run the suite in WSL or Linux. |
| `privacy scan` fails | A real address or token is in a tracked file. Remove it, or mark a deliberate synthetic value with `# privacy-ok`. |

## Secret variable names

Every variable that holds a credential for a target (`token_env`, `token_id_env`, `token_secret_env`, `username_env`, `password_env`, `api_key_env`) must be named `CLAWOPS_<something>` and made for that one target, for example `CLAWOPS_VPS_1_TOKEN`. The old defaults (`PROXMOX_TOKEN_ID`, `PROXMOX_TOKEN_SECRET`, `BMC_USER`, `BMC_PASS`, `UNIFI_API_KEY`, `HEADSCALE_API_KEY`) still work. Anything else is refused, so a config file (for example one inside a project you cloned) cannot make ClawOps send `ANTHROPIC_API_KEY`, `GITHUB_TOKEN` or the Discord webhook to a machine. `CLAWOPS_NODE_TOKEN`, `CLAWOPS_DISCORD_WEBHOOK` and `CLAWOPS_CONFIG` can never be used for a target other than a single hand-written `remote_nodes` entry (`CLAWOPS_NODE_TOKEN` only). If you already use other names, either rename them or start clawops with `CLAWOPS_ALLOW_ANY_ENV=1` (set in the environment, which a config file cannot do). `clawops setup` generates names that include the device's address, so a new device can never be given the name of an existing target's secret.

## Config mistakes are loud

A config with a repeated key, an unknown top-level section (for example `remote_node:` for `remote_nodes:`), a bad address (including one with `user:password@`) or an out-of-range setting (`retention_days` below 1, `max_jsonl_bytes` below 64 KiB) is refused with a message that names the field or line, never the value, so a token pasted into the wrong place is not echoed to the terminal. `doctor` never creates folders or databases, and on a machine that is not Linux it warns that the workstation check cannot read anything there (use `os_info` for that machine).
