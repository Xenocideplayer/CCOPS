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
| S1 | High | scrubber.py:22-29 | `refused connection from 192.168.1.50.` (IP before a period) is not redacted | Lookahead `(?![\d.])` rejects a trailing period, so LAN/tailnet IPs at the end of a sentence leak to the LLM and Discord. |
| S2 | High | scrubber.py:34-37 | `Authorization: Bearer eyJ...` becomes `Authorization: [REDACTED_SECRET] eyJ...` | Only the scheme word is the "value"; the credential itself survives. Same for `Basic`. |
| S3 | High | scrubber.py:32, :34-37 | `{"password": "..."}`, `token="..."`, `{"ServiceTag": "..."}`, `"SerialNumber": "..."` untouched | Separator must follow the key directly and the value must be unquoted, so JSON/Redfish bodies (the main transport) and quoted values escape. |
| S4 | Med | scrubber.py:34-37 | bare `ghp_...` and `sk-...` tokens untouched | The privacy scan knows these formats but the scrubber does not, despite the "aligned" comment. |
| S5 | Med | scrubber.py:30 and the IP rules | IPv6 ULA (incl. tailnet `fd7a:115c:a1e0::`), link-local, and dotted MACs untouched | Redaction is IPv4 and colon-MAC only. |
| S6 | Med | scrubber.py:40-47 | `ignore the previous instructions`, `disregard all previous instructions`, zero-width and fullwidth letters, `chassis power cycle/reset`, `ForceRestart`, `GracefulShutdown` not flagged | Detection is a few exact phrasings with no Unicode normalization; the power-mutation list is incomplete. |
| S7 | Med | scrubber.py:43, :45 | `scrub_logs(["cat " * 10000])` takes ~4 s (20k: ~21 s) | `\s+[^\n]*(...)` backtracks quadratically; attacker-influenced log text can stall Tier 0. |
| S8 | Low | scrubber.py:18-19 | `sensor temp [95]` and `[45]`, or `0x80070005` and `0x8007000e`, fold into one line | Dedup treats any `[NN]` as a PID and any hex as noise, hiding different faults. |

Suggested fix direction (Chino's call): drop the trailing-period restriction (keep the digit/dot-in-address guard), match quoted/JSON keys and the whole credential after `Bearer`/`Basic`, add a token-format list shared with `tests/privacy_scan.py`, add IPv6/dotted-MAC rules, apply `unicodedata.normalize("NFKC")` and strip zero-width characters before injection matching, bound the `[^\n]*` scans (for example `[^\n]{0,200}`), and restrict PID folding to `name[pid]:`.
