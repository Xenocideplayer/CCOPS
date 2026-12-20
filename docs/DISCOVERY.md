# Finding your devices (`clawops setup`)

ClawOps can find the machines on a home or lab network and write its config for you. It works for any hardware, not only rack servers.

```bash
uv run clawops setup                 # guided: scan, choose, save
uv run clawops discover --json       # just look; writes nothing
```

The GUI Setup page is the same wizard. It shows the YAML to copy or download and writes no file.

## What it does

1. Picks your private network automatically (or use `--network 192.168.1.0/24`). Only private ranges are allowed (10/8, 172.16/12, 192.168/16, 100.64/10), at most 1024 addresses. Public addresses are refused. <!-- privacy-ok -->
2. Checks each address for a short list of ports, plus an IPMI presence ping for BMCs.
3. Looks at what answered, without logging in: the SSH banner, the title and `Server` header of the web front page, the Redfish root, and whether Ollama answers.
4. Names each device (server BMC, Proxmox, NAS, Raspberry Pi, router, printer, UPS, other) and suggests how to monitor it.
5. Writes a validated config that merges into your existing one. It keeps a `.bak`, refuses to touch a file that does not validate, and marks devices you already monitor.

## What it never does

It never logs in, tries passwords, sends anything to the device beyond a plain read, follows redirects, or leaves your network. Device text is untrusted: control characters are stripped and lengths bounded. The config holds only the **names** of environment variables for credentials, never the values. It never writes addresses into the repository.

## How each device is monitored

| Found | Monitored with | Needs |
| --- | --- | --- |
| Proxmox VE | Proxmox adapter | read-only API token (env var names) |
| Server BMC with Redfish (iDRAC 7+, iLO 4+, Supermicro X11+, OpenBMC, Lenovo XCC) | BMC adapter, `transport: redfish` | BMC user and password in env vars |
| Older BMC with IPMI v2.0 only (iDRAC 6, older iLO and IMM) | BMC adapter, `transport: ipmi` via `ipmitool` | `ipmitool` installed, BMC user and password in env vars |
| NAS, Raspberry Pi, mini PC, router, printer, UPS web page, anything else | `generic_targets`: TCP and plain HTTP reachability and response time | nothing |
| A machine answering on port 18445 | `remote_nodes`: `clawops-node` (Linux) or `clawops-probe` (Windows, macOS, BSD); discovery cannot tell which | the token you set as `CLAWOPS_NODE_TOKEN` there; see [PROBE.md](PROBE.md) |
| UniFi, Headscale, NUT UPS | their adapters | as in [SETUP_AND_USAGE.md](SETUP_AND_USAGE.md) |

A generic device shows `healthy` when every required probe answers, `degraded` when an optional probe is down or it is slow, and `critical` when a required probe fails. HTTP status below 500 counts as alive. This tells you a device is up and responsive, not what is inside it.

## After setup

```bash
uv run clawops doctor     # config, devices, credentials (names only), tools, reachability
uv run clawops tui        # or: uv run clawops gui
```

If a device you expected is missing, it may be asleep, firewalled, or on another subnet: run setup again with `--network`.

## Not verified

Detection and monitoring are tested against local stand-in services and recorded response shapes. They have not been run against real hardware yet; real-device results belong in `captures/raw/` (gitignored) and `docs/HARDWARE_TESTING.md`.
