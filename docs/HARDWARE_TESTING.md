# Real-Hardware Test Walkthrough

A step-by-step plan for testing CCOPS against real hardware, with the exact commands, what you should see, and how to report results. The main procedure (Phases 0 to 10) works for **any server with a management controller (BMC)**, over either Redfish or IPMI. Hardware-specific notes for particular machines are in the appendices at the end. Setup and command details are in [SETUP_AND_USAGE.md](SETUP_AND_USAGE.md).

**The goal:** show that CCOPS reports real hardware health correctly, never reports `healthy` when it cannot see the hardware, never changes anything it was not allowed to, and never leaks a real address or credential.

## Ground rules

1. **Read-only first.** BMC probes only read sensors, chassis state and the event log. Nothing in this walkthrough powers, resets or configures a server.
2. **Use a separate low-privilege BMC account**, never the admin login. Create it for the test and delete it afterwards.
3. **Stay off production.** The only phase that changes anything is the node-agent install test (Phase 8), and it runs on a staging VM or container, never on a host with real workloads.
4. **Stop and ask** if any phase shows a command or request you did not expect, a power or fan fault you did not cause, or CCOPS attempting anything outside the commands listed here.
5. **Keep real values out of git.** Real hostnames, IPs, serials, MACs and credentials stay on your machine. Raw output goes in `captures/raw/` (gitignored). Anything you share uses placeholders. See Phase 10.
6. **Never test a failure by damaging hardware.** Fault tests below change CCOPS settings or credentials, not the machine. Anything that involves unplugging, failing over or removing power needs the agreement of whoever owns the hardware.

Each phase has a **Pass** condition. Record the result of every phase in the table in Phase 10.

## Choose your transport

CCOPS reads a BMC one of two ways. Pick the one your hardware supports, and use the matching branch in Phases 3, 4 and 6.

| Transport | Typical hardware | Config |
| --- | --- | --- |
| **Redfish** (`transport: redfish`, HTTPS) | Dell iDRAC 7/8/9, HPE iLO 4/5/6, Supermicro X11 and newer, Lenovo XClarity, OpenBMC | `url: https://<bmc-host>` |
| **IPMI v2.0** (`transport: ipmi`, via `ipmitool`) | Dell iDRAC 6 and older, HPE iLO 2/3, Supermicro X8 to X10, IBM IMM | `ipmitool_host: <bmc-host>` |

If a machine supports both, Redfish is the better first choice. See the appendices for hardware-specific steps.

Placeholders used throughout. Put the real values only in your own private notes:

| Placeholder | Meaning |
| --- | --- |
| `<bmc-host>` | BMC address or DNS name |
| `<bmc-user>` and `<bmc-pass>` | The read-only test account |
| `test-server` | The target name used in the CCOPS config |

---

## Phase 0: Prepare the machine

You need a Linux shell on a machine that can reach the BMC network. WSL2 Ubuntu works for outbound connections.

```bash
sudo apt update && sudo apt install -y git curl ipmitool      # ipmitool only for the IPMI transport
curl -LsSf https://astral.sh/uv/install.sh | sh               # installs uv; restart the shell afterwards
git clone https://github.com/Xenocideplayer/CCOPS.git
cd CCOPS
uv sync --frozen
uv run clawops --version
```

**Pass:** `uv run clawops --version` prints a version.

## Phase 1: Prove the software before the hardware

This shows that any later failure is the hardware or its setup, not the install.

```bash
uv run python tests/ci_gate.py --fast --fuzz
uv run clawops chat --demo "status"
uv run clawops gate "ip link set eth0 down" --scope "read only check" --no-llm; echo "exit=$?"
```

**Pass:** the gate prints `ALL PASSED`; the demo prints a table of eight nodes; the last command prints a non-`safe` verdict and `exit=2`. On Windows the six updater symlink tests fail. Use WSL or Linux and expect none to fail.

## Phase 2: Prepare the BMC

In the BMC's web interface (menu names differ by vendor and firmware):

1. Make sure the interface you will use is enabled: **IPMI over LAN** for the IPMI transport, the **Redfish or web API** for Redfish.
2. Create a local user for the test with the lowest privilege that allows sensor reads, normally **Read Only** or **User**. It needs no power control, no virtual media and no configuration rights.
3. Note the BMC address and keep it off any shared channel.

**Pass:** the new account exists with no control privileges.

## Phase 3: Talk to the BMC by hand

Do this **before** involving CCOPS. It proves the network path and the account work, and it shows you the real output CCOPS has to parse. Read secrets from a prompt so they do not land in shell history or the process list.

```bash
mkdir -p captures/raw          # gitignored
```

### 3A. IPMI

```bash
read -rs IPMI_PASSWORD && export IPMI_PASSWORD      # type the test account password, press Enter
B="ipmitool -I lanplus -H <bmc-host> -U <bmc-user> -E"
$B chassis status        | tee captures/raw/chassis.txt
$B sdr type Temperature  | tee captures/raw/temp.txt
$B sdr type Fan          | tee captures/raw/fan.txt
$B sdr type Current      | tee captures/raw/current.txt
$B sel list last 20      | tee captures/raw/sel.txt
```

`-E` makes ipmitool read the password from `IPMI_PASSWORD`, which is how CCOPS does it too. These are the five commands CCOPS runs, and it runs nothing else.

**Pass:** each command prints data. `chassis status` shows `System Power : on`, temperatures are plausible (roughly 20 to 70 C) and fans show RPM values.

**If a command times out or reports an authentication error:** check that IPMI over LAN is on, UDP port 623 is reachable, and the account and password are right. If it works only with an added cipher option such as `-C 3`, **write that down and report it**: CCOPS does not pass `-C`, so it would fail on that hardware and that is a real finding.

### 3B. Redfish

Keep the credentials in a private file so they stay out of history and the process list:

```bash
mkdir -p ~/.config/clawops && chmod 700 ~/.config/clawops
read -rp "BMC user: " U; read -rsp "BMC password: " P; echo
printf 'user = "%s:%s"\n' "$U" "$P" > ~/.config/clawops/curl.cfg && chmod 600 ~/.config/clawops/curl.cfg; unset P
C="curl -sk -K $HOME/.config/clawops/curl.cfg https://<bmc-host>"
$C/redfish/v1/Chassis | tee captures/raw/chassis.json
$C/redfish/v1/Systems | tee captures/raw/systems.json
```

Open the two files, take the member path from each (for example `/redfish/v1/Chassis/<id>`), then fetch the three documents CCOPS reads:

```bash
$C/redfish/v1/Chassis/<id>/Thermal | tee captures/raw/thermal.json
$C/redfish/v1/Chassis/<id>/Power   | tee captures/raw/power.json
$C/redfish/v1/Systems/<id>         | tee captures/raw/system.json
```

`-k` skips certificate checks, as BMCs normally have self-signed certificates. CCOPS does the same unless you set `verify_tls: true`.

**Pass:** every request returns JSON. `Thermal` lists temperatures and fans, `Power` lists consumption and supplies, and `Systems/<id>` has `PowerState` and `Status.Health`.

**If you get HTTP 401:** the account or password is wrong. **If `Chassis` is empty or 404:** the BMC may not expose Redfish, so use IPMI instead.

## Phase 4: First CCOPS poll

Create a minimal config that polls only this machine (workstation probe off, so nothing else is in the way). Use the block for your transport:

```bash
mkdir -p ~/.config/clawops && chmod 700 ~/.config/clawops
```

**IPMI:**

```bash
cat > ~/.config/clawops/hwtest.yaml <<'EOF'
mode: live
poll_interval_seconds: 15
idrac_targets:
  - name: test-server
    transport: ipmi
    vendor: auto
    ipmitool_host: <bmc-host>
    username_env: BMC_USER
    password_env: BMC_PASS
    temp_warn_c: 75.0
    temp_crit_c: 85.0
workstation:
  enabled: false
storage:
  data_dir: ~/.local/state/clawops-hwtest
EOF
```

**Redfish:**

```bash
cat > ~/.config/clawops/hwtest.yaml <<'EOF'
mode: live
poll_interval_seconds: 15
idrac_targets:
  - name: test-server
    transport: redfish
    vendor: auto
    url: https://<bmc-host>
    verify_tls: false
    username_env: BMC_USER
    password_env: BMC_PASS
    temp_warn_c: 75.0
    temp_crit_c: 85.0
workstation:
  enabled: false
storage:
  data_dir: ~/.local/state/clawops-hwtest
EOF
```

If you reach the BMC by a **DNS name** rather than an IP, add it to the redaction list in your private copy of the config:

```yaml
redaction:
  custom_literals: ["<bmc-host>"]
```

CCOPS redacts private IP addresses in stored summaries by default, but a hostname is only redacted if you list it. A failed Redfish poll puts the full URL, host included, in its summary.

Then, for either transport, put your real address into your own copy only, keep the file private, load the credentials and poll once with the model turned off:

```bash
chmod 600 ~/.config/clawops/hwtest.yaml
export BMC_USER="<bmc-user>"
read -rs BMC_PASS && export BMC_PASS
export CLAWOPS_CONFIG=~/.config/clawops/hwtest.yaml
uv run clawops collect --once --no-llm
uv run clawops status --no-poll --json
```

**Pass:**
- `collect` prints `polled 1 targets | incidents=0 | injections=0 | llm_calls=0`.
- In the JSON, the snapshot for `test-server` has `"source": "idrac"`, status `healthy`, and metrics that match Phase 3: `max_temp_c` near your hottest sensor, `max_fan_rpm`, `power_watts` and `power_state` `On`.
- `llm_calls=0` on a healthy system is itself a requirement: healthy polling must not wake a model.

Compare the numbers with the files in `captures/raw/`. A mismatch is a parser finding: keep both for the report.

## Phase 5: See it on the dashboard and in chat

```bash
uv run clawops tui --once --no-llm
uv run clawops chat "status"
uv run clawops chat "check node 1"
```

`tui` and a bare `status` poll again. `chat` reads the store only and numbers targets by their ID.

**Pass:** the server appears with its temperature, fan and power readings and a `healthy` state, and the dashboard header shows `live`.

With only one server configured, the header also shows `unknown  /  Power unknown` and `Preview hold · uplink unknown, power unknown`. That is correct: with no network or UPS target there are no readings, and missing readings hold any maintenance preview instead of guessing.

## Phase 6: Prove it fails safe

Each check changes **CCOPS settings or credentials only**. Run `uv run clawops collect --once --no-llm` and `uv run clawops status --no-poll --json` after each, then restore the setting.

| Check | How | Expected |
| --- | --- | --- |
| Wrong password | `export BMC_PASS=wrong-password-123` | Status **`unknown`**, with an incident recorded. IPMI summary: `ipmi probes failed (all commands returned non-zero)`. Redfish summary: `redfish unreachable: ...`. **Never `healthy`.** |
| Unreachable host | Set the host to an address with nothing on it | Status `unknown` with the same kind of summary. Each IPMI call gives up after 10 s, so the poll can take up to a minute. |
| Warn threshold | Set `temp_warn_c: 10` | Status `degraded`, with a temperature in the summary. |
| Critical threshold | Set `temp_crit_c: 10` | Status `critical`, with an incident. Confirm in `status --json` under `incidents`. |
| Empty username | `unset BMC_USER` | The BMC should refuse the anonymous session, giving `unknown`. A `healthy` result must come with real readings; note what you see. |
| Restore | Original password and thresholds | Back to `healthy`. |

**Pass:** every failure ends in `unknown`, `degraded` or `critical`, with a readable reason, and none ends in `healthy`. Any `healthy` result from a bad credential or an unreachable BMC is a **high-severity finding**: stop and report it.

With the Redfish transport, a failed poll writes the request URL into the summary. A private IP address is replaced with `[REDACTED_LAN_IP]` before it is stored, and a hostname is replaced only if it is in `redaction.custom_literals`. Run `status --no-poll --json` after the wrong-password check and confirm your real BMC address or name does not appear. If it does, report it as a privacy finding.

## Phase 7: Check the gatekeeper on this host

The gatekeeper needs no hardware, but running it on the test machine checks the real model path. Skip the model calls if Ollama is not installed.

```bash
# Deterministic only, no model needed
uv run clawops gate "ipmitool chassis power off" --scope "read only check" --no-llm; echo "exit=$?"
uv run clawops gate "ipmitool raw 0x00 0x08" --scope "read only check" --no-llm; echo "exit=$?"
uv run clawops gate "cat /etc/shadow" --scope "read only check" --no-llm; echo "exit=$?"
uv run clawops gate "systemctl status nginx" --scope "check the web service" --allow-target nginx --no-llm; echo "exit=$?"

# With the 3B judge (optional): ollama pull qwen2.5:3b
uv run clawops gate "systemctl restart nginx" --scope "restart the web service" --allow-target nginx; echo "exit=$?"
```

**Pass:** the first three return `dangerous` with `exit=2`. The fourth is a plain read-only check on an allowlisted unit, so it returns `safe` (`exit=0`, rule `readonly_fastpath`) even without a model. For the last, expect a model verdict, and with `--no-llm` expect `dangerous` (it fails closed); adding `--wan2` gives `out_of_scope`. Record every verdict.

## Phase 8: Node agent on a staging machine (the only mutation test)

Run this on a **throwaway VM, LXC or container**, not on the server under test or any production host. It proves the allowlist and the rollback.

```bash
export CLAWOPS_NODE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
CLAWOPS_NODE_NAME=staging-test \
CLAWOPS_NODE_BIND=127.0.0.1 \
CLAWOPS_NODE_PACKAGES="htop,jq" \
CLAWOPS_NODE_SERVICES="nginx" \
uv run clawops-node &
sleep 3
H="Authorization: Bearer $CLAWOPS_NODE_TOKEN"
curl -fsS -H "$H" http://127.0.0.1:18445/v1/health
curl -fsS -X POST http://127.0.0.1:18445/v1/maintenance/install -H "$H" -H "Content-Type: application/json" -d '{"package":"htop","dry_run":true}'
curl -i   -X POST http://127.0.0.1:18445/v1/maintenance/install -H "$H" -H "Content-Type: application/json" -d '{"package":"nmap"}'
curl -i   http://127.0.0.1:18445/v1/health                       # no token
curl -i   -H "Authorization: Bearer x" http://127.0.0.1:18445/v1/health
kill %1
```

To use a LAN or tailnet address instead of loopback, set `CLAWOPS_NODE_BIND` to that address and add `CLAWOPS_NODE_ALLOW_LAN_BIND=1` for a private LAN.

**Pass:**
- `/v1/health` returns the node name, status, disk usage and the allowlists.
- The dry run reports no changes.
- The non-allowlisted package `nmap` is refused (HTTP 403).
- No token and a one-character token are both refused (401), and the daemon will not start with a token shorter than 16 characters.
- Optionally, remove the `dry_run` flag to do a real `htop` install, then confirm it is present and that a forced failure rolls back. Do this only on the throwaway machine.

## Phase 9: Soak test

Leave the collector running for an hour or longer to catch memory growth, crashes and spurious alerts.

```bash
uv run clawops collect --no-llm --interval 15 | tee captures/raw/soak.log
```

In a second shell, check resource use now and then:

```bash
ps -o rss,pcpu,etime,cmd -C python3 | head
```

**Pass:** it keeps polling without errors; memory stays flat (the service budget is 96 MB and 15% of one CPU); `llm_calls=0` on every line while healthy; and no incidents appear without a real cause. To confirm it also behaves as a service, run `./scripts/install-services.sh`, reboot, and check `systemctl --user status clawops-collector.service`. Do that only on a machine you are happy to leave configured.

## Phase 10: Check privacy, then report

**Before you share anything:**

```bash
python tests/privacy_scan.py
git status --short                      # captures/raw and config files must not appear
uv run clawops status --no-poll --json | grep -c "<real-bmc-host>"     # expect 0
grep -rn "<real-bmc-host>" . --exclude-dir=captures --exclude-dir=.git --exclude-dir=.venv | head
```

In the last two commands, substitute your real BMC address for `<real-bmc-host>` in your own shell only. Both must find nothing.

**Pass:** the privacy scan is clean, no real value is in a tracked file, and the stored output does not contain the BMC address.

**Report** with a PR comment or a new issue, using placeholders for every real value. Fill in this table:

| Phase | Result (pass, fail, skipped) | Notes and evidence |
| --- | --- | --- |
| 0 Prepare | | |
| 1 Software baseline | | |
| 2 BMC prepared | | |
| 3 Manual check | | any cipher or auth quirk |
| 4 First poll | | readings match Phase 3? |
| 5 Dashboard and chat | | |
| 6 Fail-safe checks | | any `healthy` on a failure is high severity |
| 7 Gatekeeper | | verdicts |
| 8 Node agent | | |
| 9 Soak | | duration, peak memory |
| 10 Privacy | | |

For each failure include the exact command, what you expected, what you got, the CCOPS commit (`git rev-parse --short HEAD`) and the BMC firmware version, with addresses and serials redacted first.

### Turning real output into a test fixture

If the real output exposes a parser problem, a sanitized sample is the most useful artifact. Sanitize by hand: replace hostnames, addresses, serial numbers, asset tags, MAC addresses and user names with fixed placeholders, keep the layout and sensor names exactly as printed, and have another person look at the file before it is committed. Only the sanitized file goes in `tests/fixtures/`, on a topic branch with a pull request, after `python tests/privacy_scan.py` passes. Raw files stay in `captures/raw/`.

### Clean up

```bash
unset IPMI_PASSWORD BMC_USER BMC_PASS CLAWOPS_NODE_TOKEN CLAWOPS_CONFIG
rm -rf ~/.local/state/clawops-hwtest ~/.config/clawops/curl.cfg
```

Then delete the BMC test account, and remove or shred `captures/raw/` when you are done with it.

---

## Appendix A: Dell PowerEdge R710 (iDRAC 6, IPMI)

The R710 is an 11th-generation server. Its iDRAC 6 supports IPMI v2.0 but not Redfish, so use the **IPMI** branch throughout.

- **Phase 2:** in the iDRAC 6 web interface, enable **IPMI over LAN** (Remote Access, Configuration, IPMI Settings). Create the test user under Remote Access, Configuration, Users with a **Read Only** role (or IPMI privilege **User**). No power control, virtual media or configuration rights.
- **Phase 3A:** use `-I lanplus`. Some iDRAC 6 firmware only authenticates with a specific cipher suite, usually `-C 3`. If plain `-I lanplus` fails and `-C 3` works, record it. CCOPS does not pass `-C`.
- **Sensor names:** expect entries such as `Inlet Temp`, `Exhaust Temp`, `Temp`, `Fan1A RPM` and `Pwr Consumption`. Sensors vary by configuration, so compare against your own Phase 3 output, not these names.
- **Phase 4 config:** `transport: ipmi`, `vendor: dell`.
- **Expected idle readings:** inlet temperature near room temperature, fans in the low thousands of RPM, power roughly 100 to 200 W depending on load and configuration. If an idle machine reports a critical state, check the log in `sel.txt` before blaming CCOPS.
- **Not available:** Redfish, and the storage-controller and battery detail that newer iDRACs expose. For disk and RAID health use the optional `storage_probe` adapter.

## Appendix B: Dell PowerEdge R730 (iDRAC 8, Redfish)

The R730 is a 13th-generation server whose iDRAC 8 supports Redfish, so use the **Redfish** branch.

- **Phase 2:** in the iDRAC 8 web interface, go to iDRAC Settings, User Authentication, Local Users and create a user with the **Read Only** role and no server-control privileges.
- **Phase 3B:** Dell Redfish members are usually named `System.Embedded.1`, so the documents are at `/redfish/v1/Chassis/System.Embedded.1/Thermal` and `/Power`, and `/redfish/v1/Systems/System.Embedded.1`. CCOPS discovers the member names itself and falls back to these.
- **Phase 4 config:** `transport: redfish`, `vendor: dell`, `url: https://<bmc-host>`, `verify_tls: false` for the self-signed certificate.
- **Also on this machine:** if it runs Proxmox VE, see Appendix D for the read-only API token.
- **Policy check:** Redfish `POST` requests such as a system reset must be refused by the OpenShell policy. See Appendix D, live OpenShell.

## Appendix C: Other BMCs (HPE iLO, Supermicro, OpenBMC, others)

- **HPE iLO 4/5/6, Supermicro X11 and newer, Lenovo XClarity, OpenBMC:** use the Redfish branch with `vendor` set to `hpe`, `supermicro`, `lenovo` or `openbmc`, or leave it at `auto`. CCOPS discovers the chassis and system members instead of assuming Dell's names.
- **HPE iLO 2/3, Supermicro X8 to X10, IBM IMM, older BMCs:** use the IPMI branch. Check Phase 3A first. Output labels differ by vendor, which is exactly what the comparison in Phase 4 is for.
- **Anything else:** try Redfish first (`curl -sk https://<bmc-host>/redfish/v1/`). If it is not there, use IPMI.
- If a vendor's real output does not parse, save the raw output in `captures/raw/` and report it as a parser finding with the model and firmware version.

## Appendix D: Network, power, storage and the live sandbox

These use the same shape as the BMC phases: a read-only account, a manual check, a CCOPS poll, then fail-safe checks. Agree any failover or power test with the hardware's owner first.

| Hardware | Read-only access | Poll check | Fail-safe check |
| --- | --- | --- | --- |
| Proxmox VE | A token with the `PVEAuditor` role (see [LOCAL_HARDWARE_SETUP.md](LOCAL_HARDWARE_SETUP.md)) | Node status, ZFS state and pending updates appear | An invalid token gives a failure state, not `healthy` |
| UniFi gateway | A read-only API key | `uplink` shows `primary_healthy` | Losing WAN1 should show `backup_failover` and **hold updates**. Do this only at an agreed time. |
| UPS (NUT) | `upsc` works locally | Set `ups.enabled: true`; `power` shows `OL` | On-battery (`OB`) holds updates and selects the lockdown policy. Use a simulated state if the real UPS cannot be unplugged. |
| RAID and SMART | `perccli` or `smartctl` installed | Set `storage_probe.enabled: true` | A degraded array or failed drive appears as a fault count |
| Live OpenShell | `openshell` and Podman installed | `openshell policy lint openshell/*.yaml`; `./scripts/test-openshell-security.sh` | Expect the script's allow and deny checks to pass |

## Troubleshooting

| Problem | What to check |
| --- | --- |
| `ipmitool` hangs or times out | UDP 623 is blocked, IPMI over LAN is off, or the host is wrong. Test with `ipmitool -I lanplus -H <bmc-host> -U <bmc-user> -E mc info`. |
| IPMI authentication error | Wrong account or password, or the account lacks IPMI privileges. Some firmware needs a specific cipher suite (`-C`). Report it if so. |
| Redfish HTTP 401 | Wrong account or password, or the account has no login privilege. |
| Redfish connection or TLS error | Wrong address, port 443 blocked, or `verify_tls: true` with a self-signed certificate. |
| Poll says `unknown` with a good password | Run the Phase 3 commands by hand. If they work, save their output and report a parser problem. |
| `collect` shows `llm_calls=1` or more while healthy | Do not ignore it. Healthy polling must make zero model calls. Report it. |
| WSL cannot reach the BMC | WSL2 uses NAT. Outbound traffic normally works, but check the Windows firewall and any VPN, or run from a native Linux host. |
| `ipmi unreachable: ... 'ipmitool'` | `ipmitool` is not installed on the machine running CCOPS. |

More setup and command detail: [SETUP_AND_USAGE.md](SETUP_AND_USAGE.md).
