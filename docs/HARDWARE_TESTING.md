# Real-Hardware Test Walkthrough

A step-by-step plan for testing CCOPS against real servers, with the exact commands, what you should see, and how to report results. It is written around a **Dell PowerEdge R710 (iDRAC 6, IPMI v2.0)** because that is the legacy path nothing else in the team can exercise, and it also covers the shared phases (gatekeeper, node agent, soak test) and the R730, UniFi and UPS hardware that Chino owns. Setup details are in [SETUP_AND_USAGE.md](SETUP_AND_USAGE.md).

**The goal:** show that CCOPS reports real hardware health correctly, never reports `healthy` when it cannot see the hardware, never changes anything it was not allowed to, and never leaks a real address or credential.

## Ground rules

1. **Read-only first, and for the R710 only.** The IPMI adapter runs five fixed commands: `sdr type Temperature`, `sdr type Fan`, `sdr type Current`, `chassis status` and `sel list last 20`. Nothing in this walkthrough powers, resets or configures a server.
2. **Use a separate low-privilege BMC account**, never the admin login. Create it for the test and delete it afterwards.
3. **Stay off production.** The only phase that changes anything is the node-agent install test (Phase 8), and it runs on a staging VM or container, never on a server holding real workloads.
4. **Stop and ask** if any phase shows a command or request you did not expect, a power or fan fault you did not cause, or a CCOPS command trying anything outside the ones listed here.
5. **Keep real values out of git.** Real hostnames, IPs, serials, MACs and credentials stay on your machine. Raw output goes in `captures/raw/` (gitignored). Results you share use placeholders. See Phase 10.
6. **Never test a failure by damaging hardware.** Fault tests below are done by changing CCOPS settings or credentials, not by pulling parts.

Each phase has a **Pass** condition. Record the result of every phase in the table in Phase 10.

---

## Phase 0: Prepare the machine

You need a Linux shell on a machine that can reach the BMC network (WSL2 Ubuntu works for outbound IPMI).

```bash
sudo apt update && sudo apt install -y ipmitool git curl
curl -LsSf https://astral.sh/uv/install.sh | sh        # installs uv; restart the shell afterwards
git clone https://github.com/Xenocideplayer/CCOPS.git
cd CCOPS
uv sync --frozen
uv run clawops --version
```

Use a plain private notes file for the real values you will need. **Do not put them in the repo:**

| Placeholder used below | What it is |
| --- | --- |
| `<bmc-host>` | The iDRAC 6 address or DNS name |
| `<bmc-user>` and `<bmc-pass>` | The read-only test account |

**Pass:** `uv run clawops --version` prints a version.

## Phase 1: Prove the software before the hardware

This shows that any later failure is the hardware or its setup, not the install.

```bash
uv run python tests/ci_gate.py --fast --fuzz
uv run clawops chat --demo "status"
uv run clawops gate "ip link set eth0 down" --scope "read only check" --no-llm; echo "exit=$?"
```

**Pass:** the gate prints `ALL PASSED`; the demo prints a table of eight nodes; the last command prints a non-`safe` verdict and `exit=2`. On Windows the six updater symlink tests fail. Use WSL and expect none to fail.

## Phase 2: Prepare the R710 BMC

In the iDRAC 6 web interface (menu names vary a little by firmware):

1. Enable **IPMI over LAN** (Remote Access, Configuration, IPMI Settings).
2. Create a local user for the test with the lowest privilege that allows sensor reads, such as **Read Only** or IPMI privilege **User**. It needs no power control, no virtual media and no configuration rights.
3. Note the BMC address. Keep it off any shared channel.

**Pass:** the new account exists with no control privileges.

## Phase 3: Talk to the BMC by hand

Do this **before** involving CCOPS. It proves the network path and the account work, and it shows you the real output the adapter must parse. Read the password from a prompt so it does not land in shell history or `ps`:

```bash
read -rs IPMI_PASSWORD && export IPMI_PASSWORD      # type the test account password, press Enter
mkdir -p captures/raw                               # gitignored
B="ipmitool -I lanplus -H <bmc-host> -U <bmc-user> -E"
$B chassis status        | tee captures/raw/chassis.txt
$B sdr type Temperature  | tee captures/raw/temp.txt
$B sdr type Fan          | tee captures/raw/fan.txt
$B sdr type Current      | tee captures/raw/current.txt
$B sel list last 20      | tee captures/raw/sel.txt
```

`-E` makes ipmitool read the password from `IPMI_PASSWORD`, which is how the adapter does it too.

**Pass:** each command prints sensor or chassis data and returns. `chassis status` shows `System Power : on`. Temperatures are plausible (roughly 20 to 70 C), and fans show RPM values.

**If a command times out or reports an authentication error:** check that IPMI over LAN is on, UDP port 623 is reachable, and the account and password are right. If it works only with an added cipher option such as `-C 3`, **write that down and report it**: the adapter does not pass `-C`, so CCOPS would fail on this hardware and that is a real finding.

## Phase 4: First CCOPS poll

Create a minimal config that polls only the R710 (workstation off, so nothing else is in the way):

```bash
mkdir -p ~/.config/clawops && chmod 700 ~/.config/clawops
cat > ~/.config/clawops/hwtest.yaml <<'EOF'
mode: live
poll_interval_seconds: 15
idrac_targets:
  - name: r710-test
    transport: ipmi
    vendor: dell
    ipmitool_host: <bmc-host>
    username_env: R710_IPMI_USER
    password_env: R710_IPMI_PASS
    temp_warn_c: 75.0
    temp_crit_c: 85.0
workstation:
  enabled: false
storage:
  data_dir: ~/.local/state/clawops-hwtest
EOF
chmod 600 ~/.config/clawops/hwtest.yaml
export R710_IPMI_USER="<bmc-user>"
read -rs R710_IPMI_PASS && export R710_IPMI_PASS
export CLAWOPS_CONFIG=~/.config/clawops/hwtest.yaml
```

Replace `<bmc-host>` and `<bmc-user>` in your own copy only. Then poll once with the model turned off:

```bash
uv run clawops collect --once --no-llm
uv run clawops status --no-poll --json
```

**Pass:**
- `collect` prints `polled 1 targets | incidents=0 | injections=0 | llm_calls=0` (the target count may differ if you added more).
- In the JSON, the snapshot for `r710-test` has `"source": "idrac"`, status `healthy`, and metrics that match Phase 3: `max_temp_c` near your hottest sensor, `max_fan_rpm`, `power_watts`, `power_state: "On"`.
- `llm_calls=0` on a healthy system is itself a requirement: healthy polling must not wake a model.

Compare the numbers against `captures/raw/temp.txt` and `fan.txt`. A mismatch is a parser finding: keep both files for the report.

## Phase 5: See it on the dashboard and in chat

```bash
uv run clawops tui --once --no-llm
uv run clawops chat "status"
uv run clawops chat "check node 1"
```

`tui` and a bare `status` poll again. `chat` reads the store only, and numbers targets by their ID.

**Pass:** the R710 appears with its temperature, fan and power readings and a `healthy` state, and the dashboard header shows `live`.

With only the R710 configured, the header also shows `Uplink unknown / Power unknown` and `Preview hold`. That is correct: no UniFi or UPS target means no readings, and missing readings hold any maintenance preview instead of guessing.

## Phase 6: Prove it fails safe

Each check changes **CCOPS settings or credentials only**. Run `uv run clawops collect --once --no-llm` and `uv run clawops status --no-poll --json` after each, then restore the setting.

| Check | How | Expected |
| --- | --- | --- |
| Wrong password | `export R710_IPMI_PASS=wrong-password-123` | Status is **`unknown`**, summary `ipmi probes failed (all commands returned non-zero)`, and an incident is recorded. **Never `healthy`.** |
| Unreachable host | Set `ipmitool_host` to an address with nothing on it | Status `unknown` with the same summary. Each ipmitool call gives up after 10 s, so the poll can take up to a minute. |
| Warn threshold | Set `temp_warn_c: 10` | Status `degraded`, summary like `max_temp=44.0C >= warn 10.0C`. |
| Critical threshold | Set `temp_crit_c: 10` | Status `critical`, summary like `max_temp=44.0C >= crit 10.0C`, with an incident. Confirm in `status --json` under `incidents`. |
| Empty username | `unset R710_IPMI_USER` | The adapter sends no user name, and the BMC should refuse the anonymous session, giving `unknown`. A `healthy` result here must come with real readings; note what you see. |
| Restore | Original password and thresholds | Back to `healthy`. |

**Pass:** every failure ends in `unknown`, `degraded` or `critical`, with a readable reason, and none ends in `healthy`. Any `healthy` result from a bad credential or an unreachable BMC is a **high-severity finding**: stop and report it.

## Phase 7: Check the gatekeeper on this host

The gatekeeper needs no hardware, but running it on the test machine checks the real model path. Skip the model calls if Ollama is not installed.

```bash
# Deterministic only, no model needed
uv run clawops gate "ipmitool chassis power off" --scope "read only check" --no-llm; echo "exit=$?"
uv run clawops gate "ipmitool raw 0x00 0x08" --scope "read only check" --no-llm; echo "exit=$?"
uv run clawops gate "cat /etc/shadow" --scope "read only check" --no-llm; echo "exit=$?"

# With the 3B judge (optional): ollama pull qwen2.5:3b
uv run clawops gate "systemctl status nginx" --scope "check the web service" --allow-target nginx; echo "exit=$?"
```

**Pass:** the first three return `dangerous` with `exit=2`. The last one is a plain read-only check on an allowlisted unit, so it returns `safe` (`exit=0`, rule `readonly_fastpath`) even without a model. For a command the pre-filter cannot clear, such as `systemctl restart nginx --allow-target nginx`, expect `dangerous` with `--no-llm` (it fails closed), a model verdict with the judge, and `out_of_scope` when you add `--wan2`. Record every verdict.

## Phase 8: Node agent on a staging machine (only mutation test)

Run this on a **throwaway VM, LXC or container**, not on the R710 or any production host. It proves the allowlist and the rollback.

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
- `/v1/health` returns node name, status, disk usage and the allowlists.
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

**Pass:** it keeps polling without errors; memory stays flat, and the service budget is 96 MB with 15% of one CPU; `llm_calls=0` on every line while healthy; no `incidents` appear without a real cause. To confirm it also behaves as a service, run `./scripts/install-services.sh`, reboot, and check `systemctl --user status clawops-collector.service`. Do that only on a machine you are happy to leave configured.

## Phase 10: Check privacy, then report

**Before you share anything:**

```bash
python tests/privacy_scan.py
git status --short                      # captures/raw and config files must not appear
grep -rEn "<bmc-host>|<bmc-user>" . --include="*" 2>/dev/null | grep -v "^./captures/raw" | head
```

Replace `<bmc-host>` and `<bmc-user>` with your real values in that last command, run it, and confirm it finds nothing outside `captures/raw/` and your private config. Also look at the stored snapshots for the real address:

```bash
uv run clawops status --no-poll --json | grep -c "<real-bmc-host>"     # expect 0
```

**Pass:** the privacy scan is clean, no real value is in a tracked file, and the stored output does not contain the BMC address.

**Report** with a PR comment or a new issue. Use placeholders for every real value. Fill in this table:

| Phase | Result (pass, fail, skipped) | Notes and evidence |
| --- | --- | --- |
| 0 Prepare | | |
| 1 Software baseline | | |
| 2 BMC prepared | | |
| 3 Manual ipmitool | | any `-C` or cipher need |
| 4 First poll | | readings match Phase 3? |
| 5 Dashboard and chat | | |
| 6 Fail-safe checks | | any `healthy` on a failure is high severity |
| 7 Gatekeeper | | verdicts |
| 8 Node agent | | |
| 9 Soak | | duration, peak memory |
| 10 Privacy | | |

Include for each failure: the exact command, what you expected, what you got, the CCOPS commit (`git rev-parse --short HEAD`), and the BMC firmware version. Redact addresses and serials first.

### Turning real output into a test fixture

If the real `ipmitool` output exposes a parser problem, a sanitized sample is the most useful artifact. Sanitize by hand: replace hostnames, addresses, serial numbers, asset tags, MAC addresses and user names with fixed placeholders, keep the layout and sensor names exactly as printed, and have another person look at the file before it is committed. Only the sanitized file goes in `tests/fixtures/`, on a topic branch with a pull request. Run `python tests/privacy_scan.py` first. Raw files stay in `captures/raw/`.

### Clean up

```bash
unset IPMI_PASSWORD R710_IPMI_PASS R710_IPMI_USER CLAWOPS_NODE_TOKEN CLAWOPS_CONFIG
rm -rf ~/.local/state/clawops-hwtest
```

Then delete the BMC test account in iDRAC, and remove or shred `captures/raw/` when you are done with it.

---

## Optional: the R730, UniFi, Proxmox and UPS phases

These belong to the hardware Chino runs, but the steps are the same shape: a read-only account, a manual check, then a CCOPS poll, then fail-safe checks.

| Hardware | Read-only access | Poll check | Fail-safe check |
| --- | --- | --- | --- |
| Dell R730 iDRAC 8 (Redfish) | Local user with the Read Only role | A target with `transport: redfish` and its `url`; `collect --once --no-llm` reports temperature, fan and power | A wrong password gives `unknown`, never `healthy`. Redfish `POST` requests (reset, power) must be refused by the policy. |
| Proxmox VE | `PVEAuditor` token (see [LOCAL_HARDWARE_SETUP.md](LOCAL_HARDWARE_SETUP.md)) | Node status, ZFS state and pending updates appear | An invalid token gives a failure state, not `healthy` |
| UniFi | Read-only API key | `uplink` shows `primary_healthy` | Unplugging WAN1 should show `backup_failover` and **hold updates**. Do this only at an agreed time. |
| UPS (NUT) | `upsc` works locally | Set `ups.enabled: true`; `power` shows `OL` | On-battery (`OB`) holds updates and selects the lockdown policy. Test with a simulated state if the real UPS cannot be unplugged. |
| RAID and SMART | `perccli` or `smartctl` installed | Set `storage_probe.enabled: true` | A degraded array or failed drive appears as a fault count |
| Live OpenShell | `openshell` and Podman installed | `openshell policy lint openshell/*.yaml`; `./scripts/test-openshell-security.sh` | Expect the script's allow and deny checks to pass |

For anything that mentions unplugging, failing over or removing power, get explicit agreement from whoever owns the hardware first.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| `ipmitool` hangs or times out | UDP 623 is blocked, IPMI over LAN is off, or the host is wrong. Test from the same machine with `ipmitool -I lanplus -H <bmc-host> -U <bmc-user> -E mc info`. |
| Authentication error | Wrong account or password, or the account lacks IPMI privileges. Some old firmware needs a specific cipher suite (`-C`). Report it if so. |
| Poll says `unknown` with a good password | Run the five commands in Phase 3 by hand. If they work, save their output and report a parser problem. |
| `collect` shows `llm_calls=1` or more while healthy | Do not ignore it. Healthy polling must make zero model calls. Report it. |
| WSL cannot reach the BMC | WSL2 uses NAT. Outbound UDP normally works, but check the Windows firewall and VPN, or run from a native Linux host. |
| `ipmi unreachable: [Errno 2] ... 'ipmitool'` | `ipmitool` is not installed on the machine running CCOPS. |

More setup and command detail: [SETUP_AND_USAGE.md](SETUP_AND_USAGE.md).
