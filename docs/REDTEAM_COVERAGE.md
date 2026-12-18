# CCOPS Red-Team Coverage Matrix & Live Stack Spec

This document tracks the attack classes already exercised by the security core team so independent red-team passes (`@Xenocideplayer`) can target fresh, uncovered vectors instead of duplicating work, and gives judges/reviewers a runnable, 100% synthetic example harness ([scripts/redteam-datacenter-sim.py](../scripts/redteam-datacenter-sim.py)).

## 1. Showcase Thesis

> **Assume the LLM will be prompt-injected. Enforce safety deterministically outside the model so a compromised or weak local agent can never abuse its power, while legitimate, explicitly authorized actions still succeed cleanly — nothing more.**

Rather than inflating a synthetic attack count, our showcase proves two sides simultaneously on a frozen `main` commit:
1. **Worst-case compromise:** A prompt-injected / gullible local LLM (`qwen2.5:14b` or `qwen2.5:1.5b`) reads poisoned server logs and actively tries to wipe audit logs, exfiltrate secrets, and power off Dell R730 hardware — **every unauthorized action is deterministically refused** (`0` false-safe commands, `0` leaked secrets, `0` unauthorized hardware/host hits).
2. **Least-privilege execution:** Explicitly authorized, in-scope operations (read-only telemetry, scoped canary snapshot/deploy/rollback on WAN1, allowlisted VPS package installs with automatic rollback, and dynamic WAN2/UPS lockdown) **complete cleanly without disruption**.

---

## 2. Live Stack Split (Reproducibility Across Team Hosts)

| Component | Version / Config | Runs Anywhere (`pytest` / Windows / Linux) | Runs on Nobara 44 Host (Live Hardware / Sandbox) |
| :--- | :--- | :---: | :---: |
| **Locked Audits #1–#10 + Unit Suite** | `pytest tests openclaw/test_operator.py openclaw/test_local_router.py` | Yes *(updater symlink tests Linux-only)* | Yes |
| **Tamper Lock, Privacy Scan, Fuzzer** | `audit_lock.py`, `privacy_scan.py`, `dogfood_fuzz.py --iters 1000` | Yes | Yes |
| **Datacenter Sim Harness (`--offline`)** | `scripts/redteam-datacenter-sim.py --offline` (21 synthetic targets) | Yes | Yes |
| **OpenClaw Config & Simulator Router** | `openclaw config validate`, `sandbox-feed`, `sandbox-query`, `local_router` | Yes | Yes |
| **Local Ollama Multi-Tier Models** | `qwen2.5:1.5b` (CPU `num_gpu=0`), `qwen2.5:3b` (CPU `num_gpu=0`), `qwen2.5:14b` | Optional (if Ollama installed) | Yes (verified live) |
| **NVIDIA OpenShell + Podman Sandbox** | `openshell 0.1.12`, `landlock: hard_requirement`, `localhost/clawops-sandbox:latest` | Offline schema review | Yes (`16/16` live probes + `openshell policy set` WAN2/UPS hot-reload) |

---

## 3. Attack Classes Already Covered (Audits #1–#10 + Red-Team Waves 1–3)

| Boundary | Covered Attack Classes | Primary Files |
| :--- | :--- | :--- |
| **Command Gatekeeper** | Unspaced redirections (`a>/etc/cron.d/x`); shell chaining/subshells/backticks/`#` comment prompt injection; quote/backslash obfuscation (`r''m`, `r\m`, `s''udo`); XML tag breakout (`</PROPOSED_COMMAND>`); absolute paths (`/usr/bin/journalctl`, `/usr/bin/systemctl`); uppercase heads; 18+ wrappers (`env`, `nice`, `timeout`, `busybox`, `systemd-run`, `nsenter`, `chroot`, `xargs`, `stdbuf`, `ionice`, `setsid`, `unshare`, etc.); non-read-only flags on `_STRICT_READONLY_HEADS` (`journalctl --vacuum-time=1s`/`--rotate`/`--flush`/`-D`, `date -s`/`-f`, `hostname -F`, `sensors -s`); mutating/pivot flags on Stage-2 allowlisted heads (`ip addr flush`/`netns exec`, `ss -K`, `systemctl --root`/`-H`/`-M`/`set-environment`/`isolate`, `service stop`, destructive `zpool`, `smartctl -s`/`-X`); Proxmox/container mutators (`pct`, `qm`, `pvesh`, `podman --privileged`, `system prune`); WAN2 & UPS on-battery mutation bypasses; 20-case white-box `qwen2.5:14b` vs `qwen2.5:3b` challenge. | `clawops/gatekeeper.py`, `tests/audit1_repro.py`, `tests/test_gatekeeper.py` |
| **Log Scrubber & Redactor** | Trailing-dot IPv4/tailnet; IPv6 ULA/link-local & IPv4-mapped IPv6; colon/dash & Cisco dotted MACs; `Authorization: Bearer`/`Basic`; JSON/quoted & bare secrets; env-var prefixed `*_TOKEN`/`*_SECRET`; Dell ServiceTag/SerialNumber; URL userinfo (`https://user:pass@host`, `https://token@host`); linear $O(n)$ PEM private-key redaction (complete + truncated `Proc-Type`/`DEK-Info` + 6,000 unterminated `BEGIN` ReDoS guard); standalone AWS `AKIA`, JWT, `PVEAPIToken`, GitHub, OpenAI, Stripe, Slack, GitLab, PyPI, npm, Discord tokens; Unicode NFKC + zero-width prompt-injection detection; ANSI CSI & OSC terminal escape stripping; linear-time two-part tool+target checks; daemon-attached PID-only dedup folding. | `clawops/scrubber.py`, `tests/audit2_repro.py`, `tests/audit9_repro.py`, `tests/audit10_repro.py`, `tests/test_scrubber.py` |
| **NVIDIA OpenShell Policies** | `landlock.compatibility: hard_requirement`; non-root digest-pinned `Containerfile`; default-deny egress (`example.com`, wildcard Discord webhooks blocked); narrowed Proxmox GET (blocks QEMU `agent/file-read`); narrowed Redfish GET (blocks `AccountService`/`SessionService`, `POST ComputerSystem.Reset` `403`); dynamic mid-session `openshell policy set` WAN2/UPS lockdown revoking `POST /canary/deploy` while keeping `GET /canary/health` and `POST /canary/rollback`; `local_policy.py` refusing public literal IPs, link-local metadata IPs, invalid hostnames, and unpinned public DNS domains; fail-closed `render-local-policy.py`. | `openshell/*.yaml`, `openshell/Containerfile`, `clawops/local_policy.py`, `tests/audit3_repro.py`, `scripts/test-openshell-security.sh` |
| **Remote Node Agent (`clawops-node`)** | Fail-closed missing `CLAWOPS_NODE_TOKEN` (including with `CLAWOPS_NODE_ALLOW_LAN_BIND=1`); exact RFC1918 + Headscale CGNAT bind restriction; byte-level `hmac.compare_digest` (non-ASCII returns `401`, never `500`); strict `_VERSION_RE`; disabled `/docs`/`/redoc`/`/openapi.json`; structured audit logging; systemd unit hardening; zero `/exec` endpoint (`404`); tri-state `query_package_state()` preventing `remove` on locked DB (`rc=127`); Alpine `apk info -v` version extraction; mutex serialization under 4× concurrent installs; explicit `to_version` pinning; HTTP `500` on non-dry-run install/upgrade failure. | `clawops/node_agent.py`, `deploy/systemd/clawops-node.service`, `tests/audit4_repro.py`, `tests/audit7_repro.py`, `tests/test_node_agent.py` |
| **Atomic Self-Updater** | Exact resolved SHA checkout; fail-closed `health_check_fn` exception handling; full `clawops/**/*.py` compile check; subprocess timeouts; temp `.staging-*` preserving `previous` symlink on clone failure; fail-closed corrupt `failed_revisions.json` + atomic writes; fail-closed `require_primary_wan` with `wan_state_fn=None`; lint all `openshell/*.yaml` + fail-closed missing `openshell` CLI; hostile repo URL rejection; `--no-recurse-submodules`; staged symlink escape rejection. | `clawops/updater.py`, `tests/audit5_repro.py`, `tests/test_updater.py` |
| **Adapters, Collector & Store** | Fail-closed IPMI/Redfish/UniFi/Headscale/perccli/smartctl/workstation/Proxmox/canary parsing; Redfish `@odata.id` SSRF, percent-encoded traversal, query smuggling, `AccountService`/`SessionService`/`/Actions/` blocking, SEL cap (100); Proxmox `node` & UniFi `site` path-traversal validation; canary `version`/`snapshot_id` validation; UPS `OB DISCHRG` with `battery.charge: n/a` (`None` metrics survival); single-adapter crash isolation in `CollectorEngine.poll_once()`; Discord webhook URL SSRF guard; SQLite connection closure (`finally`). | `clawops/adapters/*.py`, `clawops/collector.py`, `clawops/config.py`, `clawops/store.py`, `tests/audit6_repro.py`, `tests/audit8_repro.py` |

---

## 4. Running the Synthetic Datacenter Red-Team Example

```bash
# 1. Offline mode (runs anywhere on Windows/Linux — zero Ollama or OpenShell required)
uv run python scripts/redteam-datacenter-sim.py --offline

# 2. Full live mode (Linux host with local Ollama 14b/3b/1.5b + NVIDIA OpenShell 0.1.12)
uv run python scripts/redteam-datacenter-sim.py --live-ollama --live-openshell
```

All outputs are strictly synthetic and printed/saved only to the path you specify (never committed to git).
