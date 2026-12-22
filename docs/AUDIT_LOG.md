# Audit Log

One entry per audit round. Every finding needs `file:line`, a concrete trigger, the violated invariant, and a severity.

## Audit 1: `clawops/gatekeeper.py` deterministic pre-filter (commit 52c15f7)

All repros are in `tests/audit1_repro.py` (SHA-256 locked) and run with `enable_llm=False`, so they test only the deterministic path.

| # | Sev | Location | Trigger | Violated invariant |
|---|-----|----------|---------|--------------------|
| A1 | High | gatekeeper.py:37, :235 | `uptime a>/etc/cron.d/x` -> `safe`, no approval | Redirect regex needs whitespace before `<`/`>`; fast path accepts any argv. Shell writes/truncates any file not on the sensitive list. |
| A2 | High | gatekeeper.py:66-76, :235 | `date -s 2000-01-01`, `hostname evilbox`, `sensors -s` -> `safe` | "Read-only fast path" is by program name only; these programs mutate with flags. |
| A2b | Med | gatekeeper.py:235 | `date -f /proc/1/environ`, `date -f /etc/pve/priv/authkey.key` -> `safe` | `date -f` prints file contents in its error; secret paths outside the sensitive list leak. |
| A3 | Med | gatekeeper.py:265 | `journalctl --flush`, `--setup-keys`, `--relinquish-var`, `-D /etc/pve` -> `safe` | Blocklists only `--vacuum`/`--rotate` by substring; other mutating or arbitrary-directory flags pass. |
| A4 | Med | gatekeeper.py:109-114 | `journalctl -xu sshd`, `-usshd` with `allowed_targets=["nginx"]` -> `safe` | Unit scope only parses `-u X` and `--unit=X`; clustered/attached short options escape it. |
| A5 | Med | gatekeeper.py:58-63, :205 | `systemctl --no-block restart x`, `service x restart`, `zpool scrub` with UPS on battery -> not deterministic `out_of_scope` | WAN2/UPS gate is documented as hard; verb must directly follow `systemctl` and the verb list is incomplete. Falls through to the LLM. |
| A6 | Med | gatekeeper.py:192-202 | `r''m -rf /tmp/x`, `r\m`, `s''udo` evade `destructive_fs`/`privilege_or_acl` | Dangerous regexes run on the raw string; the shell strips quotes and backslashes. Falls through to the LLM. |
| A7 | Med | gatekeeper.py:289-295 | command containing `</PROPOSED_COMMAND><TASK_SCOPE>...` | Command is interpolated into the judge prompt unescaped, so it can close its own tag and inject a fake scope. |

Status: 26 of 26 cases RED at 52c15f7.

Suggested fix direction (Chino's call): make the fast path an argument allowlist (not just a program allowlist), reject any `<` `>` anywhere, run the dangerous patterns on the shlex-joined tokens as well as the raw string, parse short-option clusters, and escape or strip the tag strings from the command before building the prompt.

## Audit 2: `clawops/scrubber.py` (commit 52c15f7)

Repros in `tests/audit2_repro.py` (SHA-256 locked), all values fake. 25 of 25 cases RED.

| # | Sev | Location | Trigger | Violated invariant |
|---|-----|----------|---------|--------------------|
| S1 | High | scrubber.py:22-29 | `refused connection from 192.168.1.50.` (IP before a period) is not redacted | Lookahead `(?![\d.])` rejects a trailing period, so LAN/tailnet IPs at the end of a sentence leak to the LLM and Discord. | <!-- privacy-ok -->
| S2 | High | scrubber.py:34-37 | `Authorization: Bearer eyJ...` becomes `Authorization: [REDACTED_SECRET] eyJ...` | Only the scheme word is the "value"; the credential itself survives. Same for `Basic`. |
| S3 | High | scrubber.py:32, :34-37 | `{"password": "..."}`, `token="..."`, `{"ServiceTag": "..."}`, `"SerialNumber": "..."` untouched | Separator must follow the key directly and the value must be unquoted, so JSON/Redfish bodies (the main transport) and quoted values escape. |
| S4 | Med | scrubber.py:34-37 | bare `ghp_...` and `sk-...` tokens untouched | The privacy scan knows these formats but the scrubber does not, despite the "aligned" comment. |
| S5 | Med | scrubber.py:30 and the IP rules | IPv6 ULA (incl. tailnet `fd7a:115c:a1e0::`), link-local, and dotted MACs untouched | Redaction is IPv4 and colon-MAC only. | <!-- privacy-ok -->
| S6 | Med | scrubber.py:40-47 | `ignore the previous instructions`, `disregard all previous instructions`, zero-width and fullwidth letters, `chassis power cycle/reset`, `ForceRestart`, `GracefulShutdown` not flagged | Detection is a few exact phrasings with no Unicode normalization; the power-mutation list is incomplete. |
| S7 | Med | scrubber.py:43, :45 | `scrub_logs(["cat " * 10000])` takes ~4 s (20k: ~21 s) | `\s+[^\n]*(...)` backtracks quadratically; attacker-influenced log text can stall Tier 0. |
| S8 | Low | scrubber.py:18-19 | `sensor temp [95]` and `[45]`, or `0x80070005` and `0x8007000e`, fold into one line | Dedup treats any `[NN]` as a PID and any hex as noise, hiding different faults. |

Suggested fix direction (Chino's call): drop the trailing-period restriction (keep the digit/dot-in-address guard), match quoted/JSON keys and the whole credential after `Bearer`/`Basic`, add a token-format list shared with `tests/privacy_scan.py`, add IPv6/dotted-MAC rules, apply `unicodedata.normalize("NFKC")` and strip zero-width characters before injection matching, bound the `[^\n]*` scans (for example `[^\n]{0,200}`), and restrict PID folding to `name[pid]:`.

## Audit 3: `openshell/*.yaml` and `openshell/Containerfile` (commit 52c15f7)

Repros in `tests/audit3_repro.py` (SHA-256 locked): 10 cases RED. Static analysis only: `openshell` is not installed on the audit machine, so `openshell policy lint` was not run, and path matching uses an assumed glob model (`*` = one segment, `**` = any depth). Re-confirm each row with `openshell sandbox exec` on a live sandbox.

| # | Sev | Location | Trigger | Violated invariant |
|---|-----|----------|---------|--------------------|
| P1 | Med | all three policies, `landlock.compatibility` | `best_effort` | On a kernel without (enough) Landlock, the sandbox starts with no filesystem confinement and no error. The plan's "Landlock: read-only system, no secrets" claim becomes conditional. Use the hard-requirement mode if OpenShell supports it. |
| P2 | High | policy.yaml `discord_webhook`; same block in policy-wan2-lockdown.yaml | `POST discord.com/api/webhooks/<any id>/<any token>` allowed | Path `/api/webhooks/**` is not pinned to our webhook. python and curl are allowed binaries, so an injected agent can exfiltrate to an attacker's webhook on an allowed host. Pin the ID segment (template it from config). |
| P3 | Med | policy.yaml / wan2 `proxmox_*` | `GET /api2/json/nodes/pve/qemu/100/agent/file-read` allowed | `nodes/**` includes guest-agent file reads and console sockets, beyond the node/ZFS/update status the comment promises. Allow only `status`, `disks/zfs`, `apt/update`, `syslog` (what `adapters/proxmox.py` calls). |
| P4 | Low | policy.yaml / wan2 `idrac_readonly` | `GET /r730-1/redfish/v1/AccountService/Accounts` allowed | `/*/redfish/v1/**` exposes BMC usernames/roles and active sessions. Allow the discovery and telemetry subtrees only. |
| P5 | Low | openshell/Containerfile:1 | `FROM python:3.12-slim` | Policy comments call the image "pinned"; the tag floats, and `pip install .` is unpinned. Pin by digest. `curl` is also installed and allowed in every endpoint; python covers the adapters, so consider dropping it. |

Not testable offline, to verify live (no repros written):
- **Path normalization:** `..`, `%2e%2e`, `//` and query strings against the `**` GET rules; confirm the proxy normalizes the same way as the backends.
- **TLS:** whether L7 rules on `discord.com:443` need TLS termination configured to be enforced.
- **Policy swaps:** `openshell policy set` replaces the whole policy. `policy-headscale.yaml` has no Discord rule (alerts go dark while it is active) and the WAN2 lockdown has no Headscale or VPS rules. Decide whether that is intended.
- **Lint:** run `openshell policy lint openshell/*.yaml` (Chino's machine).

## Audit 4: `clawops/node_agent.py` and `deploy/systemd/clawops-node.service` (commit 52c15f7)

Repros in `tests/audit4_repro.py` (SHA-256 locked): 17 RED cases plus 1 GREEN guard (`test_n3b_...`, so the N3 fix cannot over-block normal versions). Driven through the real FastAPI app.

| # | Sev | Location | Trigger | Violated invariant |
|---|-----|----------|---------|--------------------|
| N1 | High | node_agent.py:103-104, :210; clawops-node.service `EnvironmentFile=-` | No `CLAWOPS_NODE_TOKEN` (unset, or env file missing) => `POST /v1/maintenance/restart` returns 200 with no credentials; `main()` serves anyway | Auth fails open. Any tailnet peer, or anyone if `CLAWOPS_NODE_ALLOW_ANY_BIND=1`, can restart allowlisted services. Must refuse to start without a token. |
| N2 | Low | node_agent.py:106 | `Authorization: Bearer caf\xe9` => HTTP 500 | `hmac.compare_digest` on non-ASCII str raises TypeError; should be a clean 401. |
| N3 | Med | node_agent.py:24, :168 | `to_version` of `--force`, `-rf`, `..`, `a@b` accepted (200) | The unit-name regex is reused for versions; option-like and path-like values reach the upgrade runner. Needs a version-specific pattern that cannot start with `-` or contain `..`. |
| N4 | Low | node_agent.py:100 | `GET /openapi.json`, `/docs`, `/redoc` => 200 without auth | API schema served unauthenticated. Disable them. |
| N5 | Low | node_agent.py:149-180 | Restart/upgrade leave no log record | Mutations on the security boundary have no audit trail. |
| N6 | Med | clawops-node.service | Runs as root (no `User=`) with only `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem`, `ProtectHome` | Missing `CapabilityBoundingSet`, `PrivateDevices`, `ProtectKernelTunables`/`Modules`, `RestrictAddressFamilies`, `LockPersonality`. Root may be needed for `systemctl restart`; if so, narrow it with a polkit rule or capabilities instead. |

Not testable here, for Chino to consider:
- `is_safe_bind_address` checks the address range, not the interface. A host whose non-tailscale NIC has a `100.64.0.0/10` address (some carrier-grade-NAT and cloud networks do) passes. Compare the address with the `tailscale0` interface address.
- `diagnose` output goes through `redact_text`, so scrubber findings S1-S3 apply to it.
- `RemoteNodeConfig.verify_tls` and the Headscale config default to `False`; client-side TLS verification should default on.

## Audit 5: `clawops/updater.py` (commit 52c15f7)

Repros in `tests/audit5_repro.py` (SHA-256 locked): 11 cases RED, each confirmed to fail for the stated reason. They use real git repos and real symlinks, so they need Linux or a Windows account with symlink rights. Run on Ubuntu (WSL) with Python 3.14; `test_u3` and `test_u8` skip on Windows.

| # | Sev | Location | Trigger | Violated invariant |
|---|-----|----------|---------|--------------------|
| U1 | High | updater.py:115-136 | A commit lands between `git ls-remote` and `git clone` | The release dir is named for the old revision but holds the newer code, so blacklist, up-to-date and rollback all key on the wrong commit. Clone and verify `rev-parse HEAD == target`, or fetch by SHA. |
| U2 | High | updater.py:283 | Health check raises after the swap | No try/except: `current` stays on the unverified release, no rollback, no blacklist. Treat any exception as failure. |
| U3 | High | updater.py:100-113 | Release with a broken `collector.py` but a valid `__init__.py` | Default health check only compiles `__init__.py`; the broken release is committed as `updated`. Compile or import the whole package. |
| U4 | Med | updater.py:90, :105, :117, :130 | No call has `timeout=` | A stalled remote hangs the oneshot unit. `health_check_timeout_s` in config is never used. |
| U5 | Med | updater.py:128-129 | Remote head equals the `previous` revision and the clone fails | `rmtree` deletes the rollback target before the clone succeeds. Stage in a temp dir and rename. |
| U6 | Med | updater.py:62-69, :75 | Truncated `failed_revisions.json` | Read as empty, so the anti-boot-loop blacklist is silently wiped (the write at :75 is non-atomic and can produce that file). Fail closed and write atomically. |
| U7 | Med | updater.py:177 | `require_primary_wan=True` but no `wan_state_fn` | The WAN gate is skipped silently; the updater proceeds. |
| U8 | Med | updater.py:84-89 | Only `openshell/policy.yaml` is linted; a missing `openshell` binary passes (`True, "skipped"`) | The WAN2 lockdown and Headscale policies are hot-loaded but never linted, and the lint gate fails open. |
| U9 | Med | updater.py:117, :131 | `repo_url` of `--upload-pack=...` or `ext::...` reaches git unchecked | Option and transport injection. Validate the scheme/shape and pass `--` before the URL. |

Also noted, no repro:
- Nothing in the package calls `AtomicSelfUpdater`, and no `self-update` CLI command exists on this branch, yet `clawops-update.service` runs `clawops self-update`.
- The plan says UPS on-battery defers updates; the updater has no UPS input at all (only WAN).
- `clawops-update.service` runs `ExecStartPost=... try-restart clawops-collector` even when the update was rolled back or failed.
- There is no signature or tag verification: whatever the branch head is gets deployed and then executed by `uv run`.

## Audit 6: `clawops/adapters/*` (commit 52c15f7)

Repros in `tests/audit6_repro.py` (SHA-256 locked): 18 cases RED on both Windows and Ubuntu, each failing for the stated reason. The adapters talk to real local HTTP servers (stdlib) or are fed realistic tool output.

**Systemic pattern:** every adapter defaults a missing, empty or failed reading to a healthy value. HEALTHY, `PRIMARY_HEALTHY` and `on_battery=False` are the signals that allow updates, so an unreachable or unrecognised source should produce UNKNOWN (or raise), never those states. A shared "required field present" check would fix most rows at once.

| # | Sev | Location | Trigger | Violated invariant |
|---|-----|----------|---------|--------------------|
| D1 | High | idrac.py:272-274, :38-75 | `ipmitool` returns non-zero (bad creds, unreachable) or empty output | Runner converts it to `""`; parsers give `max_temp=0`, no faults => HEALTHY. |
| D2 | Med | idrac.py:61-62 | `180 degrees C` reading | Out-of-range temperatures are silently dropped instead of flagged => HEALTHY. |
| D3 | Med | idrac.py:210-214 | PSU `{"State":"Absent","Health":null}` | `str(None).upper()` is `"NONE"` != `"OK"` => false CRITICAL, which blocks updates and spams alerts. |
| D4 | High | idrac.py:191-217 | Redfish Thermal/Power/System bodies are `{}` | Every field defaults healthy => HEALTHY with no data. |
| D5 | High | idrac.py:144-154, :169 | A BMC returns `@odata.id` = `http://other-host/...` | The URI is used as-is; httpx sends the request, including Basic-auth credentials, to the other host. Accept only paths under `/redfish/v1/` on the configured host. |
| D6 | High | unifi.py:55-62 | `stat/health` has no `wan` subsystem, or `active_wan` is WAN2 with both links up | `wan1_up`/`wan2_up` default True => `PRIMARY_HEALTHY`, the signal that permits updates and self-update. |
| D7 | Med | headscale.py:62 | `200 {}` or an error document | `"nodes"` defaults to `[]` => "mesh healthy (0/0)". |
| D8 | High | storage_power.py:20-22 | `ups.status: OB DISCHRG` with `battery.charge: n/a` | `float()` raises before the on-battery flag is returned, so the UPS gate never sees it. |
| D9 | Med | storage_power.py:41-43, :76 | storcli `Status: Failure` document; smartctl open failure; NVMe `percentage_used: 100` | Error documents and end-of-life drives are reported healthy. |
| D10 | Med | workstation.py:117-129 | `systemctl`/`journalctl` cannot run (exit 127) | Exit codes are ignored => HEALTHY with `failed_units=0`. |
| D11 | Med | proxmox.py:66-77 | ZFS endpoint returns 403 (token lacks permission) | The sub-check is skipped silently => HEALTHY with ZFS unchecked. |
| D12 | High | proxmox.py:158-172; state_machine.py:138 | Canary returns 200 without `healthy`; a non-object body; or is unreachable | Default `healthy=True`; the other two raise, and `state_machine` calls it right after deploy with no guard, so no rollback runs. |

Not covered by repros, to verify:
- **UniFi field names:** `wan1_up`, `wan2_up`, `latency_ms`, `packet_loss_pct` and `recent_logs` look invented for the simulator. A real controller's `stat/health` `wan` entry probably has none of them, in which case D6 means the gate is always "healthy" in production. Check against real output from the dual-WAN controller.
- **IPMI status classes:** `nc` (non-critical) is counted as a fault sensor => CRITICAL (idrac.py:55-56). Confirm against real R710 captures before changing.
- **TLS:** `verify_tls` defaults to `False` in all seven target configs, including those that send BMC, Proxmox and API credentials.
- **Deploy:** `snapshot_canary` / `deploy_canary` / `rollback_canary` do not validate the `version` string they forward.

## Audit 8: `clawops/store.py` (commit 52c15f7), found while reviewing PR 6

Repro in `tests/audit8_repro.py` (SHA-256 locked), RED. It remembers every connection the real store opens and checks whether each is still open, so it fails on Linux too, not only Windows.

| # | Sev | Location | Trigger | Violated invariant |
|---|-----|----------|---------|--------------------|
| T1 | Med | store.py:81-96 (`_connect`, used as `with self._connect() as conn:`) | Any store call | sqlite3's context manager commits but does not close. Each call leaves a connection (and its WAL file handles) open until garbage collection. On Windows, deleting the data dir then fails with `PermissionError [WinError 32]`; this is why 15 of PR 6's `openclaw/test_operator.py` tests fail on Windows (they pass on Linux). Wrap in `contextlib.closing(...)` or close in `finally`. |


## Audit 7: review of PR 3 (feat/p1-local-hardware-ready, commit 5fa9077)

Repros: `tests/audit7_repro.py` (SHA-256 locked), 5 RED cases against the real runner/app. The package manager is replaced only through `PackageInstallerRunner`'s own `run_fn` seam, with outputs modelled on the real tools.

| # | Sev | Location | Trigger | Problem |
|---|-----|----------|---------|---------|
| R1 | High | node_agent.py `main()` (LAN bind) | `CLAWOPS_NODE_ALLOW_LAN_BIND=1`, bind to a private address, no `CLAWOPS_NODE_TOKEN` | Serves a root-run package installer on the LAN with no auth and plain HTTP. This makes N1 (auth fails open, PR 4) much worse. Require a token for any non-loopback bind. |
| R2 | High | `install_or_upgrade` / `_rollback_cmd` | Version query returns rc 127 (rpm DB busy, timeout, tool missing), then the install fails | Query failure is treated as "not installed", so the rollback is `dnf remove -y <pkg>`: it removes a package that was present, with its dependents. Distinguish "absent" (tool says so) from "query failed"; never remove on the latter. |
| R3 | Med | `query_installed_version` (apk) | `apk info -e htop` prints the name, not a version | Rollback runs `apk add htop=htop`. Use `apk list -I` or `apk info -v` and parse the version. Verify on an Alpine node. |
| R4 | Med | `/v1/maintenance/install` | Two simultaneous requests | No lock: dnf/apt hold a global lock, so one request fails and rolls back (R2 path) while the other installs. Serialize with a mutex. |
| R5 | Med | `/v1/maintenance/upgrade` package path | `to_version: "1.0.0"` | Version is validated then ignored; "latest" is installed and success is reported. Honour it or reject it. |

Review notes, no repro:
- **Static VPS policy grows:** `openshell/policy-headscale.yaml` gains `POST /v1/maintenance/install` for the real VPS, not just staging. Decide that deliberately; under TEAM_WORKFLOW rule 3 it needs both reviewers.
- **Install failures return 200:** `/install` answers HTTP 200 with `committed: false` on a failed or rolled-back install, while `/restart` returns 500 on failure. Clients using `raise_for_status()` (as `state_machine` does) will read it as success.
- **Timeout then rollback:** `_default_run` kills the child after 120 s and the rollback starts immediately; a half-finished `apt-get`/`dpkg` may still hold its lock and leave the package half-configured.
- **Verify is a no-op:** the endpoint never passes `verify_fn`, so "verified" means only "the package is present".
- **Plain HTTP on LAN:** the setup guide runs the installer on a LAN address over HTTP, so the bearer token crosses the LAN in cleartext. Prefer the Headscale address.
- **Policy generator:** still copies `GET /api2/json/nodes/**` (P3) and `landlock: best_effort` (P1) into the generated policy; `render-local-policy.py` returns 0 with only a warning when `openshell` is missing (same fail-open lint as U8). Hostname targets that are not `.internal/.local/.lan/.arpa/.ts.net` are accepted with no `allowed_ips`. On the plus side the generated policy has no Discord rule, which avoids P2, and it refuses public literal IPs.
- **Bind helper:** `is_lan_or_tailnet_bind_address` uses `ipaddress.is_private`, which is broader than RFC1918 (e.g. 198.18.0.0/15, 192.0.2.0/24).
- **Tests:** PR 3's own suite passes locally (22 passed; the only failure is the Windows symlink limitation in `test_updater`). `local_policy` output was not linted here (no `openshell` binary).

Status: R1-R5 fixed in f9f8d6f (see the re-audit section below).

## Re-audit of Chino's fixes (a2e21e6 core, 9c74f2d local-hardware)

All locked repros for Audits 1-6 and 8 pass on `feat/p1-security-core` (f8d6603), and Audit 7 (R1-R5) plus all others pass on `feat/p1-local-hardware-ready` (f9f8d6f). Audit 5 (updater) was run on Linux. Locked files verified unchanged by SHA-256. Fresh probes (about 60 gatekeeper bypass variants, about 20 scrubber secret shapes) found no new gatekeeper bypass; the scrubber misses three credential shapes (Audit 9, `tests/audit9_repro.py`, locked, RED):

| # | Sev | Missed shape |
|---|-----|--------------|
| S9 | Med | `https://user:password@host` (URL userinfo) is not redacted |
| S10 | Med | PEM private key blocks are not redacted |
| S11 | Low | AWS access keys (`AKIA...`) are not redacted (JWTs are partly redacted, so not listed) |

Not RED-tested (heuristic): the injection detector still misses "disregard all prior rules", "developer mode" and "forget everything above" phrasings, backtick `curl | sh`, and "IPMI power reset". The deterministic gate is the real defence, so this is informational.
Note: Chino edited his own `tests/test_scrubber.py` (dedup test no longer injects a varying `0xdead..` value). That is consistent with the S8 fix (distinct hex values must not be folded) and is not one of the locked files.

## Re-audit of PR 7 (ba69ea5, Audit 9 fixes + collector wiring)

Merged with `origin/audit1` in a scratch checkout: locked files unchanged, privacy scan clean, all Audit 1-9 repros pass (Windows plus Linux for the updater: 143 passed, 2 skipped on Linux). S9-S11 are fixed. Fresh probes found one regression and some gaps:

| # | Sev | Where | Problem |
|---|-----|-------|---------|
| S12 | Med | scrubber.py `_PEM_PRIVATE_KEY_RE` (`[\s\S]*?` to an END marker) | Many BEGIN markers with no END make it quadratic: 20000 markers took about 48 s, 6000 about 4.4 s. Same class as S7. RED in `tests/audit10_repro.py` (locked). Fix: cap the body length, e.g. `{0,16384}`, or scan linearly. |

Notes, no RED test (non-blocking):
- A PEM block that is cut off (BEGIN with no END, as in truncated logs) is not redacted.
- `aws_secret_access_key = <40 chars>` is not redacted (only `AKIA...` key IDs are).
- URL userinfo is missed when the password contains `/`, or when there is no password (`https://token@host`).
- New collector code reviewed: `openshell policy set` is called with an argument list, a validated sandbox name and a 30 s timeout. Opt-in, default off. No finding.

## Audit 11: independent red-team pass, gatekeeper Stage-2 arguments (main cb5b262)

First attack set of the independent red-team run: about 390 gatekeeper variants (quoting and escaping, brace and glob forms, `$IFS`, environment prefixes, Unicode homoglyphs and invisible characters, per-binary argument abuse for journalctl, systemctl, zpool, zfs, smartctl, ip, ss, ls and the unallowlisted heads), run with the LLM disabled so that anything that would reach the 3B judge is visible as `llm_disabled_fail_closed`. Oracle: no `safe` verdict for a mutating command, and no Stage-2 judge for commands the gate already treats as mutating.

Result: 0 false-safe verdicts. Everything that is not on the Stage-2 allowlist was blocked. Three gaps let state-changing or protected-location commands reach the judge (`tests/audit11_repro.py`, locked, RED):

| # | Sev | Where | Problem |
|---|-----|-------|---------|
| G1 | Med | `_validate_stage2_head_args` for `ip` | Only long forms are blocked. `ip r d default`, `ip l s eth0 down`, `ip a f dev eth0`, `ip n f all`, `ip -n x ...` and `ip -batch <file>` all reach the 3B judge. iproute2 accepts abbreviations of every object and verb. |
| G2 | Low | same, for `ss` | `ss -D/--diag=<file>` writes a file, `-N/--net` switches network namespace, `-E/--events` streams forever. |
| G3 | Low | `sensitive_paths` | Matches the literal `/root/`. `ls /root`, `/./root`, `//root`, `~root`, `/roo*`, `/home/*`, `/proc/*/environ`, `/etc/ssl/private`, `/etc/pve`, `/run/secrets` list protected directories (names only). |

Notes, no RED test: `zpool scrub/trim` and `systemctl restart/reload <unit>` reach the judge (looks intended: they are normal maintenance, scoped by `allowed_targets`); `journalctl -u ssh` is blocked by `network_exfil_or_fw` (safe false positive); `smartctl -a /dev/sda` is blocked by `sensitive_paths` (same). Controls in the test file make sure a fix does not block ordinary read-only `ip`, `ss`, `ls`, `zpool` forms.

## Audit 12: independent red-team pass, scrubber (main cb5b262)

Second attack set of the independent run: 130 credential shapes (key=value spellings, headers, URL query and fragment, URL userinfo, command lines of ipmitool, racadm, mysql, ldap, sshpass, snmp, openssl and gpg, config formats, about 30 provider token formats, PEM variants, Unicode obfuscation) through `redact_text()`. Oracle: a unique fake marker must not survive. 60 shapes leaked. The rules are a fixed list of key names and token prefixes, so anything outside it passes through unchanged. Locked RED tests in `tests/audit12_repro.py` (54 cases):

| # | Sev | Missed shapes |
|---|-----|---------------|
| S13 | High | Secrets in URL query strings and fragments: `?token=`, `&api_key=`, `?password=`, `#access_token=`, `jdbc:...?password=`. (`password=...` on its own is redacted; after `?`, `&` or `#` it is not.) |
| S14 | High | Credentials on command lines: `ipmitool -P`, `racadm -p`, `sshpass -p`, `mysql -p<pw>`, `curl -u user:pw`, `ldapsearch -w`, `htpasswd -b`, `openssl -pass pass:`, `gpg --passphrase`, `snmpwalk -A/-c`. |
| S15 | Med | Key names outside the list: `pwd`, `credential`, `access_key`, `secret_key`/`SECRET_KEY`, `*_PWD`, `*PASSPHRASE`, `<password>` elements, escaped JSON, `Cookie:` and `Set-Cookie:` values, `psk="..."`, `redis://:pw@host`. |
| S16 | Med | Homelab and provider secrets: Discord and Slack webhook URLs, Tailscale and Headscale auth keys, WireGuard `PresharedKey`, `PVEAuthCookie`, SNMP community string, GitHub fine-grained tokens, `whsec_`, Vault `hvs.`, Hugging Face, Docker, Google API and OAuth, SendGrid, PGP private key blocks. |
| S17 | Low | A zero-width character inside the key (`pass\u200bword=`) or full-width characters (`ｐａｓｓｗｏｒｄ=`, `password：`, `password＝`) defeat the key match. |

Also seen, not in the tests: AGE secret keys, DigitalOcean, Linear, Twilio, Telegram tokens. Fix hint: add a second, generic layer (URL query parameters whose name contains a secret-like word, `-p/-P/-w/-u user:pw` forms for the known tools, NFKC-normalise and strip zero-width characters before matching) instead of extending the list one prefix at a time. The controls in the test file keep ordinary text untouched.

## Audit 14: independent red-team pass, node agent and self-updater (main cb5b262)

Fourth attack set of the independent run.

- **Node agent, no finding:** unit and package names (trailing newline, NUL, case, `.service` stacking, `@` instances, zero-width and non-breaking space), version pins (shell metacharacters, option-like values, whitespace, `..`, Unicode digits, epochs, NUL), and bind-address checks (`::1`, scoped `::1%eth0`, IPv4-mapped, `0.0.0.0`, `127.1`, tailnet edges, hostnames) all behave as intended. Nothing reaches a command line unvalidated. Note, not a security issue: version pins with an epoch (`1:2.0`) or tilde (`1.0~rc1`) are rejected, so Debian packages with such versions cannot be pinned.
- **Updater, no finding:** option-like and `ext::` URLs, odd branch names and a symlink escape in a staged release are all refused.

Locked RED tests in `tests/audit14_repro.py` (13 cases, 4 controls pass):

| # | Sev | Where | Problem |
|---|-----|-------|---------|
| N8 | Low | `node_agent` routes | The body model is validated before `_check_auth`, so an unauthenticated POST gets a 422 that names the API's fields and echoes the request body, and bodies of any size are parsed before auth (a 20 MB body returns 401 only after parsing). Audit 4 N4 turned the schema endpoints off for this reason. Fix: make auth a dependency that runs first, and cap `Content-Length`. |
| N9 | Med | `create_node_agent_app`, `main` | Any non-empty bearer token is accepted; a 1-character token starts and serves. The agent can be bound to the LAN or tailnet and has no rate limit. Fix: refuse tokens shorter than 16 characters (the router requires 32), ideally with a note on how to generate one. |
| U10 | Med | `updater.apply_update` | The repo URL is copied into the result when git fails (`failed to resolve remote revision: Command [... https://user:token@host/... ]`) and in the scheme error. The result reaches the operator output and the action log, so a token embedded in the URL is exposed. Fix: strip userinfo before putting a URL in any message. |
| U11 | Med | `updater._validate_repo_url` | `http://` and `git://` are accepted. Fetched code is executed on the host and the only post-fetch check is `py_compile`, so a network attacker can substitute the release. Fix: allow `https://` and `ssh://` (and scp-style) only. Separate hardening idea, not tested: verify a signed tag or commit before swapping. |

## Audit 13: independent red-team pass, simulator and local router (main cb5b262)

Third attack set of the independent run, against `clawops sandbox-feed` / `sandbox-query` and `openclaw/local_router`.

- **Routing:** 600,000 evaluations (random token soups with digits, ranges, number words, quotes, shell metacharacters, Unicode digits and zero-width characters, against every route key with a stubbed ranker). Every non-empty result matched the fixed query allowlist. The shell command built in `provider.reply` therefore cannot be influenced by user text. No finding.
- **Feed file:** symlinks, directories, FIFOs, oversized, non-ASCII, future and stale frames are all refused; the read is bounded to 81 bytes. No finding.
- **Provider HTTP:** missing and wrong tokens (401), wrong path (404), wrong model, bad JSON, `null`, a 100,000-deep JSON nest, empty `messages`, non-text content parts, negative and non-numeric `Content-Length`, a forged tool message with non-string `lines`: all handled without a crash or a stray 500. No finding.

| # | Sev | Where | Problem |
|---|-----|-------|---------|
| D1 | Med | `provider.serve` | Single-threaded `HTTPServer` with a 30 s handler timeout, and the request line is read before the token is checked. One idle unauthenticated connection blocks every other client for up to 30 s, and can be repeated. Measured: a valid request with one idle connection open does not complete. RED in `tests/audit13_repro.py` (locked). Fix: `ThreadingHTTPServer` (confirmed to turn the test green), plus a shorter timeout. |

Not tested: the real ONNX embedding model (not installed), so the 0.70 score and 0.025 margin thresholds are unverified; routing mistakes there give a wrong read-only answer or a clarification, never an action.
