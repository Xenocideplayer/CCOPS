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

### Core (required)

| Need | Minimum / Notes |
| --- | --- |
| **OS** | Linux recommended for real hardware probes, systemd services, and updater tests. On Windows use WSL Ubuntu (or run `clawops-probe` natively for read-only host stats). |
| **Python** | **3.11 or newer** (`3.12` tested in CI). |
| **Package manager** | [**uv**](https://docs.astral.sh/uv/) — `uv sync --frozen` installs all pinned runtime & test dependencies from `uv.lock` (`FastAPI`, `uvicorn`, `httpx`, `pydantic`, `PyYAML`, `rich`). |
| **RAM / Disk** | ~150 MB RAM and ~500 MB disk for the collector + Web GUI without local LLMs. |

### Optional: Local AI Stack (zero cloud API keys)

Everything works deterministically with `--no-llm` (zero models needed). To enable local AI triage, 3B/14B Gatekeeper plan auditing, and the Web Console's live SSE Decision Tree (`clawops gui --llm`):

| Component | Recommended Spec / Notes |
| --- | --- |
| [**Ollama**](https://ollama.com/) | Local daemon on `http://127.0.0.1:11434` (loopback only). |
| **Tier-1 Triage (`qwen2.5:1.5b`)** | Pinned to CPU (`tier1_num_gpu: 0`, `tier1_num_ctx: 8192`). ~1.5 GB RAM. |
| **Gatekeeper Judge (`qwen2.5:3b`)** | Pinned to CPU (`gatekeeper_num_gpu: 0`, `gatekeeper_num_ctx: 8192`). ~2.5 GB RAM. |
| **Tier-2 Planner & Second-Opinion Auditor (`qwen2.5:14b`)** | GPU recommended (12–16 GB VRAM or 16+ GB unified/system RAM, `tier2_num_ctx: 16384`). |

Pull the three local models once:

```bash
ollama pull qwen2.5:1.5b
ollama pull qwen2.5:3b
ollama pull qwen2.5:14b
```

### Optional: Hardware Probes & Sandbox Enforcement

| Tool | Needed For |
| --- | --- |
| `lm-sensors` (`sensors`) | Local Linux workstation CPU/NVMe/GPU temperatures and fan RPM readings. |
| `nut-client` (`upsc`) | Live NUT UPS telemetry (mains/battery status, charge %, runtime, real power draw in watts, and load %). |
| `ipmitool` | Legacy IPMI BMCs without Redfish (e.g. Dell iDRAC 6). Modern iDRAC 7/8/9, iLO, Supermicro, and OpenBMC use HTTPS Redfish directly with no extra binary. |
| `smartctl` / `perccli` | Opt-in SMART drive health and hardware RAID probes (`storage_probe`). |
| **Podman + NVIDIA OpenShell (`openshell`)** | Rendering/linting Landlock + L7 proxy policies and running live kernel/network sandbox isolation tests (`./scripts/test-openshell-security.sh`). |
| **Node.js** | Running the JS panel-layout unit tests and browser console checks (`node openclaw/check_console.cjs`). |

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

The `chat --demo` commands use no hardware, network, model or webhook. The last line (`tui --once`) is different: it polls the targets in your configuration.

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

`clawops` looks for a config in this order: `--config FILE`, the `CLAWOPS_CONFIG` variable, then `config/clawops.local.yaml`. **With none of those it stops and tells you to run `clawops setup`. It never invents a fleet.** Simulated data exists only in the clearly labelled offline demos (`clawops gui --demo`, `clawops chat --demo`) and in `sim/`, which the live code never imports. When the config comes from `config/clawops.local.yaml` in a folder other than the install folder, `clawops` prints a notice naming the file it used, so a config planted in a cloned repository is not picked up silently; run it from a folder you trust or pass `--config`.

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
| top level | `mode`, `poll_interval_seconds`, `discord_webhook_env` | `mode` is always `live`. `poll_interval_seconds` from 2 to 86400 (default 15). `discord_webhook_env` names the variable holding the optional alert webhook (default `CLAWOPS_DISCORD_WEBHOOK`). |
| `proxmox_targets[]` | `name`, `url`, `node`, `token_id_env`, `token_secret_env`, `verify_tls`, `check_zfs`, `check_updates`, `canary_service_url`, `allowed_os_templates`, `clone_vmid_min`, `clone_vmid_max` | Token variables default to `PROXMOX_TOKEN_ID` and `PROXMOX_TOKEN_SECRET`. `clone_vmid_min` must be at least 200 and `clone_vmid_max` below 9000 (defaults 200 and 299). |
| `idrac_targets[]` | `name`, `transport` (`redfish` or `ipmi`), `vendor`, `url` (Redfish), `ipmitool_host` (IPMI), `username_env`, `password_env`, `verify_tls`, `temp_warn_c`, `temp_crit_c` | Redfish for iDRAC 7/8/9, iLO, Supermicro, OpenBMC. IPMI for iDRAC 6 and other legacy BMCs. Defaults: `BMC_USER` and `BMC_PASS`. For several BMCs with different logins, give each target its own `username_env` and `password_env` (named `CLAWOPS_...`, see [Secret variable names](#secret-variable-names)). |
| `unifi` | `url`, `api_key_env`, `site`, `verify_tls`, `wan1_name`, `wan2_name`, `max_latency_ms`, `max_packet_loss_pct` | Drives the Dual-WAN gate. |
| `headscale` | `url`, `api_key_env`, `verify_tls`, `key_expiry_warn_days` | Mesh status, read-only. |
| `remote_nodes[]` | `name`, `url`, `token_env`, `maintenance_token_env`, `verify_tls`, `allow_insecure_maintenance`, `allowlisted_services` | Hosts running `clawops-node` (Linux) or `clawops-probe` (Windows, macOS, BSD; see [PROBE.md](PROBE.md)). Polled every cycle, in parallel, over `GET /v1/health` (including detected USB UPS devices via sysfs). `token_env` defaults to `CLAWOPS_NODE_TOKEN` (read-only). Optional `maintenance_token_env` (strictly `CLAWOPS_*`) names the separate maintenance token, which `clawops cleanup` uses and the GUI sends for the dry-run check of an approved request; it must be a different variable from every node's `token_env`. That token can authorise live changes, so it is sent only over https with `verify_tls: true` or to a loopback or tailnet address, unless `allow_insecure_maintenance: true` (default `false`) is set. A plan step reaches a node only if its target is exactly `name`. See [GUI.md](GUI.md). `url` must be `http://` or `https://` with no `user:password@`. The name must be safe (letters, digits, `.`, `_`, `-`) and not used by another target. |
| `generic_targets[]` | `name`, `host`, `kind`, `latency_warn_ms`, `probes[]` (1 to 8, each `kind: tcp` with `port` or `kind: http` with `url`, plus `required`, `verify_tls`, `timeout_s`) | Anything else: TCP and HTTP reachability, no credentials. See [DISCOVERY.md](DISCOVERY.md). |
| `os_info` | `enabled`, `name`, `disk_warn_pct`, `disk_crit_pct`, `mem_warn_pct` | Opt-in extra facts (OS, uptime, memory, disk, battery, restart needed) about the machine ClawOps itself runs on, any OS. See [OS_PLUGINS.md](OS_PLUGINS.md). |
| `workstation` | `enabled`, `disk_warn_pct`, `disk_crit_pct`, `check_smart` | Local Linux probe (CPU, RAM, disk, `sensors` temps & fans, failed systemd units). Disable it for hardware-only test runs. |
| `ups` | `enabled`, `ups_spec`, `lockdown_sandbox` | Opt-in NUT (`upsc`) probe. Reports battery charge, runtime, `ups.realpower` (watts) and `ups.load` (%) into Overview; on-battery triggers the lockdown policy. |
| `storage_probe` | `enabled`, `check_perccli`, `perccli_bin`, `smart_devices` | Opt-in RAID and SMART. |
| `ollama` | `url`, `tier1_model`, `tier1_num_ctx`, `gatekeeper_model`, `gatekeeper_num_ctx`, `tier2_model`, `tier2_num_ctx`, `*_num_gpu` | Keep `tier1_num_gpu: 0` and `gatekeeper_num_gpu: 0`. Context defaults: `8192` (Tier-1 & 3B Gatekeeper) and `16384` (Tier-2 14B planner & second-opinion auditor). |
| `gating` | `allowlisted_mutable_targets`, `defer_updates_on_backup_wan`, `defer_updates_on_ups_battery`, `auto_rollback_on_verify_failure` | The only targets that may ever be changed. |
| `self_update` | `repo_url`, `branch`, `install_root`, `keep_releases`, `require_primary_wan` | `repo_url` must be `https://`, `ssh://`, scp-style or a local path. |
| `storage` | `data_dir`, `retention_days`, `max_jsonl_bytes`, `max_jsonl_backups` | SQLite WAL store location and log rotation. `retention_days` 1 to 3650 (default 14), `max_jsonl_bytes` at least 64 KiB (default 10 MiB), `max_jsonl_backups` 1 to 100 (default 7). |
| `redaction` | `enabled`, `redact_private_ips`, `redact_tailnet_ips`, `redact_mac_addresses`, `redact_service_tags`, `custom_literals` | Applied before anything is stored or sent to a model. |

### 5.3 Render the OpenShell policies

```bash
uv run python scripts/render-local-policy.py --config config/clawops.local.yaml
```

This writes and lints `openshell/policy.local.yaml` and `openshell/policy.local-wan2-lockdown.yaml` (both gitignored). Hardware gets `GET` only. A generic HTTP target gets no rule: a path rule cannot limit the query string, and on many plugs and relays the query is the command. The host collector does those probes, and the file names each such target in a `# WARNING` line. `POST` mutations are scoped to the `remote_nodes` you listed (a `clawops-probe` host is listed the same way but only ever serves `GET`; it answers the others with 405), and the lockdown policy removes them during WAN2 failover or UPS battery power. Needs the `openshell` CLI for the lint step.

## 6. Command reference

Global option: `--config PATH` goes **before** the subcommand, for example `uv run clawops --config config/clawops.local.yaml status`. `CLAWOPS_CONFIG` works instead.

| Command | What it does | Touches hardware? |
| --- | --- | --- |
| `collect [--once] [--no-llm] [--interval N]` | Poll all configured targets, store snapshots, create incidents. Prints `polled N targets \| incidents=... \| injections=... \| llm_calls=...`. | Yes, read-only |
| `status [--json] [--no-poll]` | Show fleet, WAN, incidents and deployments. Polls first unless `--no-poll`. | Yes unless `--no-poll` |
| `tui [--once] [--refresh S] [--no-llm]` | Live Rich dashboard. Polls the configured targets. | Yes |
| `gui [--demo] [--no-poll] [--llm] [--no-open] [--no-approvals] [--host H] [--port N]` | Optional local web dashboard: dials, graphs, node detail, gate tester, setup wizard and approvals. Loopback only (default `127.0.0.1:8765`). See [GUI.md](GUI.md). | Yes unless `--demo` or `--no-poll` |
| `setup [--network CIDR] [--yes] [--output FILE]` | Find devices on your network and write a validated config (default `config/clawops.local.yaml`). See [DISCOVERY.md](DISCOVERY.md). | Scans your private range |
| `discover [--network CIDR] [--gateway] [--gateway-host IP] [--proxmox] [--proxmox-url URL] [--insecure-tls] [--json]` | Same scan, prints what it found and writes nothing. A saved UniFi key or Proxmox token is only sent when you pass the flag, over verified https, to a host you named, configured or confirmed. | Scans your private range |
| `approvals list [--json]\|show ID\|approve ID\|deny ID\|consume` | Answer blocked commands from the terminal; `approve` and `deny` ask you to type the id unless `--yes`. The GUI answers the same queue. `consume --command C --scope S --target T` is for an executor: exit 0 once if that exact command was approved, otherwise exit 3. | No (records decisions) |
| `chat [--demo] [--json] [--discord-preview] [REQUEST]` | Inspect stored readings and preview node ranges. Never runs maintenance. | No (reads the store) |
| `gate COMMAND --scope TEXT [--allow-target X] [--wan2] [--ups-battery] [--no-llm] [--request-approval] [--target T]` | Judge a proposed command. Exit code 2 means not `safe`. With `--request-approval`, a blocked command is also queued for a human, bound to `--target` (default `operator`). | No |
| `update-canary --version V [--target T] [--verify-seconds S]` | Dual-WAN-gated canary update with automatic rollback. Exit 2 if refused. | Writes to the canary target |
| `rollback-canary [--target T] [--snapshot-id ID]` | Roll back an allowlisted canary. | Writes to the canary target |
| `self-update [--repo-url U] [--branch B] [--dry-run]` | Atomic in-place update with policy lint and rollback. Exit 1 if it failed or rolled back. | No (changes the install only) |
| `cleanup [--actions LIST] [--max-age-days N] [--apply --approve] [--record-dir DIR] [--no-anonymize-hosts] [--json]` | Measure what a cleanup would free (dry run by default). A live action runs only if the target is allowlisted, the WAN, UPS and quorum states of configured targets are known and good, and the command gate calls it `safe`; otherwise it is recorded as `blocked`. The gate currently calls none of the cleanup commands safe. Only the `--record-dir` files are scrubbed; console and `--json` output show real names. | Read-only unless an action passes all of the above |
| `doctor [--policy PATH] [--offline] [--json]` | Check config, devices, credential variable names (never values), tools and reachability. Exit 1 on any `FAIL`. | Plain TCP connects to your own targets |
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

Exit code 0 means `safe`; 2 means `dangerous` or `out_of_scope`. A command that changes something (restart, reload, scrub) is never `safe`, whatever the model says: it always needs a human. The gate also refuses `<`, `>`, `$`, `{`, `}` anywhere, unquoted `*`, `?`, `[`, and a program given by any path other than `/usr/bin`, `/bin`, `/usr/sbin` or `/sbin`. The gate history stores the verdict and stage only, never the command text. The exception is `--request-approval`: the approval queue keeps the command (redacted) so the approver can read it, and a denied or expired request stays in `clawops.db` until the store is pruned.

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
| `CLAWOPS_NODE_MAINTENANCE_TOKEN` | unset, 16+ chars if set | Optional second Bearer token for `/v1/maintenance/*`. See below. |
| `CLAWOPS_NODE_BIND` | `127.0.0.1` | Must be loopback or a Headscale/Tailscale `100.64.0.0/10` address. |
| `CLAWOPS_NODE_ALLOW_LAN_BIND` | `0` | `1` also allows a private LAN address. |
| `CLAWOPS_NODE_ALLOW_ANY_BIND` | `0` | Escape hatch for testing. Do not use on real hosts. |
| `CLAWOPS_NODE_PORT` | `18445` | Listen port. |
| `CLAWOPS_NODE_NAME` | `staging-node` | Name reported by `/v1/health`. |
| `CLAWOPS_NODE_SERVICES` | `nginx,caddy` | Units that may be diagnosed or restarted. |
| `CLAWOPS_NODE_PACKAGES` | `htop,jq,btop,ripgrep` | Packages that may be installed. |
| `CLAWOPS_NODE_UPGRADES` | `canary-app,htop,jq` | Targets that may be upgraded. |
| `CLAWOPS_NODE_CLEANUP_ACTIONS` | empty (none) | Cleanup actions this node accepts: any of `journal_vacuum,pkg_cache,tmp_prune,docker_dangling`. With it empty, `/v1/maintenance/cleanup` answers 403, dry runs included. |
| `CLAWOPS_NODE_DRY_RUN` | `0` | `1` makes every install and cleanup a dry run. |

**Separate maintenance token (opt-in).** When `CLAWOPS_NODE_MAINTENANCE_TOKEN` is unset, `CLAWOPS_NODE_TOKEN` opens every endpoint, so the token used for monitoring can also restart services and install or upgrade packages. When it is set to a different value, `POST /v1/maintenance/*` accepts only the maintenance token and answers 401 to `CLAWOPS_NODE_TOKEN`; the `GET` endpoints accept either token. The daemon refuses to start if it is set but shorter than 16 characters. Give the collector only `CLAWOPS_NODE_TOKEN`: it just reads `/v1/health`. `clawops cleanup` posts to `/v1/maintenance/cleanup`, dry runs included, so for a node set up this way add `maintenance_token_env: CLAWOPS_<NAME>_MAINT_TOKEN` to its `remote_nodes` entry and set that variable only in the shell where you run the cleanup; `token_env` keeps the read token.

An install records the prior state, installs through `dnf` or `apt`, verifies, and rolls back on failure. A package or unit that is not allowlisted is refused with HTTP 403. `/v1/health` also scans Linux USB sysfs read-only to report attached UPS hardware (e.g. APC, CyberPower, Eaton, Dell UPS) with its suggested NUT driver.

To install `clawops-node` as a hardened systemd service (starting in safe `CLAWOPS_NODE_DRY_RUN=1` mode with separate read-only and maintenance tokens), place your environment file at `/etc/clawops-node.env` (`chmod 600`) and enable the shipped unit:

```bash
sudo cp deploy/systemd/clawops-node.service /etc/systemd/system/clawops-node.service
sudo systemctl daemon-reload
sudo systemctl enable --now clawops-node.service
```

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
5. Never edit a locked `tests/audit*_repro.py`. A change to `openshell/*`, `gatekeeper.py`, `node_agent.py`, `scrubber.py`, `updater.py` or `adapters/*` needs review from Chino and Xenocideplayer; other files have the owners listed in `.github/CODEOWNERS`.

## 11. Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| `No configuration found. Run clawops setup ...` | There is no `--config`, no `CLAWOPS_CONFIG` and no `config/clawops.local.yaml` in the current folder. Run `clawops setup`, or pass `--config`. |
| `ClawOps config not found` | The path in `--config` or `CLAWOPS_CONFIG` is wrong. |
| `The config has problems ...` or `not valid YAML near line N` | See [Config mistakes are loud](#config-mistakes-are-loud). |
| `Refusing to start clawops-node without a strong CLAWOPS_NODE_TOKEN` | Token shorter than 16 characters or unset. |
| `Refusing to bind clawops-node` | Bind address is not loopback or tailnet. Use `CLAWOPS_NODE_ALLOW_LAN_BIND=1` for a private LAN address. |
| `ipmitool_host is required for transport='ipmi'` | An IPMI target is missing `ipmitool_host`. |
| `ipmi unreachable` or `ipmi probes failed` | Wrong host or credentials, IPMI over LAN disabled in the BMC, or UDP 623 blocked. Test `ipmitool` by hand first. |
| `policy lint` fails or `openshell` missing | Install the OpenShell CLI. The lint step is skipped without it, but live enforcement is then unproven. |
| Updater tests fail on Windows | Symlink privilege. Run the suite in WSL or Linux. |
| `privacy scan` fails | A real address or token is in a tracked file. Remove it, or mark a deliberate synthetic value with `# privacy-ok`. |

## Secret variable names

Every variable that holds a credential for a target (`token_env`, `token_id_env`, `token_secret_env`, `username_env`, `password_env`, `api_key_env`) must be named `CLAWOPS_<something>` and made for that one target, for example `CLAWOPS_VPS_1_TOKEN`. The old defaults (`PROXMOX_TOKEN_ID`, `PROXMOX_TOKEN_SECRET`, `BMC_USER`, `BMC_PASS`, `UNIFI_API_KEY`, `HEADSCALE_API_KEY`) still work. Anything else is refused, so a config file (for example one inside a project you cloned) cannot make ClawOps send `ANTHROPIC_API_KEY`, `GITHUB_TOKEN` or the Discord webhook to a machine. `CLAWOPS_DISCORD_WEBHOOK`, `CLAWOPS_CONFIG` and every `CLAWOPS_NODE_*` variable are reserved and refused for any target, with one exception: `CLAWOPS_NODE_TOKEN` is accepted as a `remote_nodes` `token_env` (it is that field's default, for a node you set up by hand; `clawops setup` never writes it). If you already use other names, either rename them or start clawops with `CLAWOPS_ALLOW_ANY_ENV=1` (set in the environment, which a config file cannot do); that allows any plain variable name except the reserved ones. `clawops setup` generates names that include a hash of the device's address, so a new device can never be given the name of an existing target's secret.

## Config mistakes are loud

A config with a repeated key, an unknown top-level section (for example `remote_node:` for `remote_nodes:`), a bad address (including one with `user:password@`), a credential variable that breaks the rules above, a malformed file (an impossible date, a non-word key, absurd nesting), or an out-of-range setting (`poll_interval_seconds` outside 2 to 86400, `retention_days` outside 1 to 3650, `max_jsonl_bytes` below 64 KiB, `max_jsonl_backups` outside 1 to 100) is refused with a message that names the field or line. Address and credential-variable errors never repeat the value, so a token pasted into the wrong place is not echoed to the terminal; name checks (target names, Proxmox `node`, UniFi `site`, generic `host`, template names) say what is wrong without quoting it, and a setting name that is not a plain lower-case word shows as `<key>`. Every target needs its own name (a Proxmox host and its BMC are `r730-pve` and `r730-bmc`, not both `r730`); two with the same name are refused. Every section refuses keys it does not know (a misspelt `verify_TLS` is an error, not a silent default). `doctor` never creates folders or databases, and on a machine that is not Linux it warns that the workstation check cannot read anything there (use `os_info` for that machine).
