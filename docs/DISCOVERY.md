# Finding your devices (`clawops setup`)

ClawOps can find the machines on a home or lab network and write its config for you. It works for any hardware, not only rack servers.

```bash
uv run clawops setup                 # guided: scan, choose, save
uv run clawops discover --json       # just look; writes nothing
```

The GUI Setup page is the same wizard. It shows the YAML to copy or download and writes no file.

## What it does

1. Picks the /24 your machine is on (or use `--network 192.168.1.0/24`). Only private ranges are allowed (10/8, 172.16/12, 192.168/16, 100.64/10), at most 1024 addresses. Public addresses are refused. <!-- privacy-ok -->
2. Tries a TCP connect to 16 ports on each address (SSH, web, SMB, printing, NUT, Proxmox, Ollama, 18445 and a few other web ports), plus a UDP IPMI presence ping (port 623) to hosts that answered and have no Redfish.
3. Looks at what answered, without logging in: the SSH banner, the title and `Server` header of the web front page, the Redfish root, whether Ollama answers, and the reverse DNS name.
4. Names each device (Redfish BMC, IPMI BMC, Proxmox, UniFi, `clawops-node` or `clawops-probe`, NUT UPS, Ollama, NAS, router, DNS filter, Home Assistant, printer, Linux machine, web device, unknown) and suggests how to monitor it.
5. Writes a validated config that merges into your existing one. It keeps the previous file as a `.bak` (comments in it are not carried over), refuses to touch a file that does not validate, and marks devices you already monitor.

## What it never does

It never logs in, tries passwords, sends anything to the device beyond a plain read, or follows redirects. Every probe goes to an address in the range you scan; the one exception is the reverse DNS lookup, which goes to whatever DNS server your machine uses. HTTPS certificates are not checked during the scan (devices usually have self-signed ones). Device text is untrusted: control characters are stripped and lengths bounded. The config holds only the **names** of environment variables for credentials, never the values. Each generated name is `CLAWOPS_<device>_<hash of its address>_...`, so a device can never be given the variable an existing target's secret is stored under (see "Secret variable names" in [SETUP_AND_USAGE.md](SETUP_AND_USAGE.md)). Addresses go only into the config file you choose (by default the gitignored `config/clawops.local.yaml`). An Ollama server it finds is listed as a plain device and is never set as `ollama.url`: set that yourself if it really is yours.

## How each device is monitored

| Found | Monitored with | Needs |
| --- | --- | --- |
| Proxmox VE | Proxmox adapter | read-only API token (env var names); check the guessed `node` name |
| Server BMC with Redfish (iDRAC 7+, iLO 4+, Supermicro X11+, OpenBMC, Lenovo XCC) | BMC adapter, `transport: redfish` | BMC user and password in env vars |
| Older BMC with IPMI v2.0 only (iDRAC 6, older iLO and IMM) | BMC adapter, `transport: ipmi` via `ipmitool` | `ipmitool` installed, BMC user and password in env vars |
| NAS, Raspberry Pi, mini PC, router, printer, UPS web page, anything else | `generic_targets`: TCP and plain HTTP reachability and response time | nothing |
| A machine answering on port 18445 | `remote_nodes`: `clawops-node` (Linux) or `clawops-probe` (Windows, macOS, BSD); discovery cannot tell which | the token you set as `CLAWOPS_NODE_TOKEN` there; see [PROBE.md](PROBE.md) |
| UniFi, NUT UPS | their adapters (one of each) | as in [SETUP_AND_USAGE.md](SETUP_AND_USAGE.md) |
| Headscale | not detected; add `headscale:` by hand | as in [SETUP_AND_USAGE.md](SETUP_AND_USAGE.md) |

A generic device shows `healthy` when every required probe answers, `degraded` when an optional probe is down or it is slow, and `critical` when a required probe fails. HTTP status below 500 counts as alive. This tells you a device is up and responsive, not what is inside it.

## After setup

```bash
uv run clawops doctor     # config, devices, credentials (names only), tools, reachability
uv run clawops tui        # or: uv run clawops gui
```

If a device you expected is missing, it may be asleep, firewalled, or on another subnet: run setup again with `--network`.

## Not verified

Detection and monitoring are tested against local stand-in services and recorded response shapes. They have not been run against real hardware yet; real-device results belong in `captures/raw/` (gitignored) and `docs/HARDWARE_TESTING.md`.
