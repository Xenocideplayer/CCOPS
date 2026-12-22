# ClawOps v2 — Master Architecture, Multi-Vendor Support & 3-Person Team Plan

> **Hackathon:** DEV Community × OpenClaw Clawmas Challenge (`A Clawmas Miracle` + `North Pole Security: NVIDIA OpenShell`)  
> **Hard Deadline:** Thursday, **Dec 24, 2026 at 09:59 EET** (`Dec 23, 2026 11:59 PM PT`) — **7 days remaining**  
> **Verified Baseline:** Core MVP built & tested in Chino's pre-hackathon scratch MVP (not in this repo) (`15/15` pytest passing, live CPU Ollama verified at `100% CPU / 0% VRAM`, live NVIDIA OpenShell `v0.1.12` `ALLOW + DENY + WAN2` hot-reload verified `9/9` with `0` iDRAC reset hits).

---

## 1. System Architecture (4 Concentric Security Boundaries)

ClawOps separates **observation**, **semantic gating**, **sandbox enforcement**, and **remote execution** into four independent layers so no single compromised log, prompt injection, or misconfigured tool can damage hardware or production workloads:

### Full End-to-End Architecture Overview
```mermaid
flowchart TD
    subgraph L1["Layer 1 - Operator & Lifecycle"]
        DISC["Discord Bot: Chat, Alerts (approvals planned)"]
        TUI["Rich Live TUI: clawops tui"]
        UPD["Atomic Self-Updater: Symlink Swap + Policy Lint + Rollback"]
    end

    subgraph L2["Layer 2 - Zero-Waste 3-Tier Control Plane"]
        T0["Tier 0: Collector + 40:1 Scrubber + Redactor + SQLite WAL"]
        T1A["Tier 1A: CPU Triage Elf - Ollama qwen2.5:1.5b"]
        T1B["Tier 1B: 3-Way Command Gatekeeper - Pre-Filter + qwen2.5:3b"]
        T2["Tier 2: OpenClaw Supervisor - Ollama qwen2.5:14b"]
    end

    subgraph L3["Layer 3 - NVIDIA OpenShell Security Boundary"]
        LL["Landlock LSM: Read-Only System + No /etc/shadow or ~/.ssh"]
        L7["L7 REST Proxy: Per-Method/Path Rules + Default-Deny Egress"]
        HR["Dynamic Hot-Reload: WAN2 & UPS On-Battery Lockdown"]
    end

    subgraph L4["Layer 4 - Multi-Vendor Homelab, Workstations & Headscale VPS Mesh"]
        BMC["Multi-Gen BMCs: Dell R730 Redfish, R710 IPMI, HPE/Supermicro/OpenBMC"]
        COMP["Compute & Storage: Proxmox VE, ZFS, PERC/MegaRAID, SMART, UPS"]
        NET["Network & Workstations: UniFi/OPNsense Dual-WAN + Local Linux"]
        MESH["Headscale 100.64.0.0/10: GET Nodes + VPS clawops-node + mTLS Gateways"]
    end

    DISC <--> T2
    TUI <--> T0
    UPD -.->|"Verify & Auto-Rollback"| T0
    T0 -->|"Anomalies Only"| T1A
    T1A -->|"JSON Brief"| T2
    T2 -->|"Proposed Action"| T1B
    T1B -->|"dangerous / out_of_scope"| DISC
    T1B -->|"safe"| LL
    LL --> L7
    HR -.->|"openshell policy set"| L7
    L7 -->|"GET Only"| BMC
    L7 -->|"GET + Scoped Canary POST"| COMP
    L7 -->|"GET Only"| NET
    L7 -->|"Typed REST on tailscale0"| MESH
```

### Diagram A — Control Plane & Security Gate Flow
```mermaid
flowchart LR
    OP["Discord + Rich TUI"] <--> OC["Tier 2: OpenClaw Supervisor"]
    T0["Tier 0: Collector + Scrubber"] -->|"Anomaly only"| T1["Tier 1A: CPU Triage 1.5B"]
    T1 -->|"JSON Incident Brief"| OC
    OC -->|"Proposed Command"| GK["Tier 1B: 3-Way Gatekeeper 3B"]
    GK -->|"safe"| OS["NVIDIA OpenShell Sandbox"]
    GK -->|"dangerous / out_of_scope"| OP
    OS -->|"L7 REST + Landlock"| TGT["Homelab + Mesh Targets"]
    UPD["Atomic Self-Updater"] -.->|"policy lint + rollback"| T0
```

### Diagram B — Multi-Vendor Hardware & Headscale Mesh Topology
```mermaid
flowchart TD
    OS["NVIDIA OpenShell L7 Proxy"]

    subgraph HomeLAN["Home & Lab Hardware"]
        R730["Dell R730: Proxmox + iDRAC 8 Redfish"]
        R710["Dell R710: iDRAC 6 IPMI v2.0"]
        OEM["Other Vendors: HPE iLO / Supermicro / OpenBMC"]
        STO["Storage & Power: ZFS / PERC / SMART / UPS"]
        NET["Network Gate: UniFi / OPNsense / Generic WAN"]
        WS["Workstations: systemd / sensors / journald"]
    end

    subgraph HeadscaleMesh["Headscale WireGuard Mesh 100.64.0.0/10"]
        HS["Headscale API: GET Nodes Only"]
        VPS["Cloud VPS: clawops-node on tailscale0"]
        REM["Optional Remote OpenShell Gateway mTLS"]
    end

    OS -->|"GET + Scoped Canary POST"| R730
    OS -->|"GET Only via IPMI"| R710
    OS -->|"GET Only Redfish/IPMI"| OEM
    OS -->|"Read-Only Probes"| STO
    OS -->|"GET Only WAN State"| NET
    OS -->|"Read-Only Local Probe"| WS
    OS -->|"GET /api/v1/node"| HS
    OS -->|"Typed Maintenance REST"| VPS
    OS -.->|"mTLS Federation"| REM
```

---

## 2. Multi-Vendor, Multi-Generation Hardware & Protocol Matrix

ClawOps avoids hardcoding to a single server model by abstracting behind **three pluggable provider interfaces** (`HardwareProvider`, `NetworkGateProvider`, `ComputeTargetProvider`) where **all hardware probes are strictly read-only** and **power/BIOS/firmware mutations do not exist in code and are blocked at OpenShell L7**.

### A. Out-of-Band Hardware Management (BMC / IPMI / Redfish)
| Transport / Tool | Supported Vendors & Generations | Read-Only Operations Used | Blocked / Prohibited | Hackathon Status |
| :--- | :--- | :--- | :--- | :--- |
| **DMTF Redfish (`transport: redfish`)** | **Dell** iDRAC 7/8/9 (12G–16G: R720, R730, R740, R750, R760), **HPE** iLO 4/5/6 (Gen8–Gen11), **Supermicro** X11/X12/X13, **Lenovo** XClarity (XCC), **ASUS** ASMB9+, **OpenBMC** | `GET /redfish/v1/Chassis/*/Thermal`, `Power`, `Systems/*`, `Storage`, `LogServices/Sel/Entries` (auto-discovers chassis/system IDs instead of assuming Dell's `System.Embedded.1`!) | `POST .../ComputerSystem.Reset`, `ForceOff`, BIOS/firmware `PATCH`/`POST` (no code methods + OpenShell `403`) | **Built (Dell iDRAC 8) + Multi-vendor Redfish path discovery in Day 1** |
| **IPMI v2.0 / RMCP+ (`transport: ipmi` via `ipmitool`)** | **Dell** iDRAC 6 (11G: **R710**, R610, R510), **HPE** iLO 2/3 (G6/G7), **Supermicro** X8/X9/X10, **IBM** IMM/IMM2, legacy **Cisco** CIMC | Hardcoded read-only subcommands ONLY: `sdr type Temperature`, `sdr type Fan`, `sdr type Current`, `chassis status`, `sel list last 20`, `fru print` | `chassis power`, `mc reset`, `raw`, `user set`, `lan set` (rejected by strict subcommand allowlist) | **Day 1 build & real Dell R710 dogfood (Person 2)** |
| **SNMP v2c/v3 (Read-Only)** | Managed switches, rack PDUs, NAS appliances (Synology/TrueNAS), legacy routers | Read-only `GET`/`WALK` on standard MIBs (interface status, temp, PSU, UPS OIDs) | `SNMP SET` | Interface ready (post-hackathon plug-in) |

### B. Storage, RAID, Host Sensors & Power (UPS) Probes
| Subsystem / Tool | Hardware & Setups Covered | Metrics & Failure Signals | Safety / Gating Impact | Hackathon Status |
| :--- | :--- | :--- | :--- | :--- |
| **ZFS (`zpool`)** | Proxmox VE, TrueNAS, Linux ZFS hosts | Pool state (`ONLINE`/`DEGRADED`/`FAULTED`), read/write/cksum errors, active scrub status | `DEGRADED`/`FAULTED` → `CRITICAL` alert + blocks host updates | **Built (Proxmox ZFS)** |
| **Hardware RAID (`perccli` / `storcli`)** | Dell PERC H700/H710/H730/H740, Broadcom/LSI MegaRAID | Virtual drive state, physical drive SMART/predictive failure, BBU/CacheVault battery health | Degraded array or failed BBU → defers risky host updates | **Day 2 read-only parser** |
| **Disk SMART (`smartctl -j`, `nvme`)** | NVMe, SATA, SAS drives on servers & workstations | Temperature, wear/percentage used, reallocated/pending sectors, media errors | Critical wear/errors → Tier-1 triage + Discord alert | **Day 2 workstation/node opt-in** |
| **Host Sensors (`sensors -j`)** | Desktops/workstations (Nobara/Fedora/Ubuntu/Arch), bare-metal servers without IPMI | CPU/GPU/motherboard/NVMe temps & fan RPMs | Over-temp → `DEGRADED`/`CRITICAL` alert | **Built & verified on Nobara 44** |
| **UPS Power (`upsc` NUT / `apcaccess`)** | APC, CyberPower, Eaton UPS units | `OL` (online) vs `OB` (on battery), battery %, runtime remaining | **On-battery (`OB`) → automatically defers all updates**, identical to `WAN2` failover | **Day 2 read-only probe + update gate** |

### C. Compute, Virtualization & Network / Mesh Layer
| Layer | Supported Platforms & Tools | Capabilities | Hackathon Status |
| :--- | :--- | :--- | :--- |
| **Hypervisors** | **Proxmox VE** (REST API), extensible to libvirt/KVM, XCP-ng, TrueNAS | Node CPU/RAM/ZFS/apt status; snapshot → deploy → verify → auto-rollback strictly on `allowlisted_mutable_targets` | **Built & verified** |
| **Remote Linux & Cloud VPS** | **`clawops-node`** daemon bound strictly to `tailscale0` (`:18445`) across **Debian/Ubuntu (`apt`)**, **Fedora/Nobara/RHEL (`dnf`)**, **Alpine (`apk`)**, Docker/Podman, `systemd` | Typed REST only: `GET /v1/health`, `GET /v1/diagnose`, `POST /v1/maintenance/{upgrade,restart}` with target-local service allowlist + auto-rollback (**zero shell `/exec`**) | **Day 1–2 build + mock VPS simulator** |
| **WAN / Uplink Gate** | **UniFi Controller** (Dual-WAN), plus pluggable **OPNsense/pfSense** & **Generic Dual-Gateway Probe** (so teammates without UniFi still get uplink gating) | `primary_healthy` vs `backup_failover` vs `degraded` → defers updates + triggers live OpenShell `policy-wan2-lockdown.yaml` hot-reload | **UniFi built; generic probe Day 2** |
| **Overlay Mesh VPN** | **Headscale / Tailscale** (`100.64.0.0/10`), extensible to raw WireGuard / NetBird | Read-only `GET /api/v1/node` discovery, offline/flapping tunnel detection, key-expiry alerts, strict Headscale ACLs (`tag:clawops-supervisor -> tag:clawops-node:18445`), optional federated remote OpenShell mTLS gateways (`:17670`) | **Day 1–2 build + `policy-headscale.yaml`** |

---

## 3. 3-Way Auto-Mode Command Gatekeeper (`qwen2.5:3b` on CPU)

Every proposed command in `"auto"` mode passes through `clawops/gatekeeper.py` before reaching OpenShell:
1. **Stage 1 — Deterministic Pre-Filter (`0 ms`, deterministic):**
   - Hard **`dangerous`**: `eval`, `base64 -d`, `curl|sh`, `wget|sh`, `$(...)`, backticks, `$IFS`, hex/octal escapes, `rm -rf`, `dd`, `mkfs`, `reboot`/`shutdown`, `iptables -F`, `ipmitool power`/`raw`, `find -delete`/`-exec`, `tar --checkpoint-action`, `rsync --delete`, `/etc/shadow`, `~/.ssh`, redirection to `/dev/*`.
   - Hard **`out_of_scope`**: references hosts, units, or paths outside the active job's declared target/scope, or attempts mutations during `WAN2` failover / UPS `OB` (on-battery).
   - Fast-path **`safe`** (`0` LLM tokens): exact allowlisted read-only diagnostics (`uptime`, `df -h`, `zpool status`, `systemctl status <allowed-unit>`).
2. **Stage 2 — Local CPU Semantic Judge (`qwen2.5:3b`, `num_gpu: 0`, `keep_alive: 60s`):**
   - Evaluates ambiguous commands inside `<PROPOSED_COMMAND>` tags against the declared task scope and returns strict JSON: `{"verdict": "safe" | "dangerous" | "out_of_scope", "reason": "..."}`.
   - **Fail-Closed:** Any timeout, malformed JSON, or offline Ollama → **`dangerous`** (a human may queue it with `gate --request-approval`; nothing queues automatically).
3. **Stage 3 — Hard Outer Wall (NVIDIA OpenShell + `clawops-node`):**
   - Even commands marked `safe` execute strictly inside OpenShell Landlock/L7 confinement or via `clawops-node`'s typed REST API.

---

## 4. 3-Person Ownership Split (Matched to Skills, AI Tools & Hardware)

| Role & AI Tool | Hardware Owned | Strictly Owned Files | Responsibilities & Guardrails |
| :--- | :--- | :--- | :--- |
| **Person 1 — Security Core, OpenShell, Gatekeeper & Fixer**<br>*(You + Antigravity)* | 2× Dell R730 (Proxmox + iDRAC 8), UniFi Dual-WAN, Nobara 44 (9950X3D + RX 7900) | `openshell/*`, `clawops/gatekeeper.py`, `clawops/node_agent.py`, `clawops/scrubber.py`, `clawops/triage/`, `clawops/updater.py`, `clawops/adapters/{idrac,headscale,raid,ups}.py`, `deploy/headscale/acl.hujson`, `deploy/systemd/*`, `tests/ci_gate.py`, `tests/dogfood_fuzz.py` | • Owns **all** security-critical code, OpenShell policies, `qwen2.5:3b` Gatekeeper, `clawops-node` security boundary, and multi-vendor Redfish/IPMI/RAID/UPS core.<br>• Runs **Stage 3 Fixes** against SHA-256-locked audit tests without weakening assertions.<br>• Dogfoods read-only on real R730s + UniFi. |
| **Person 2 — NuMos-Style Auditor, Adversarial Tester & R710 Lead**<br>*(Teammate B + Claude)* | Dell PowerEdge R710 (iDRAC 6 / IPMI v2.0) | `tests/audit*_repro.py`, `tests/fixtures/r710_ipmi_*.txt`, `docs/AUDIT_LOG.md`, `sim/homelab_sim.py` (R710/Headscale/VPS fault scenarios) | • **Stage 1 Read-Only Security Auditor (Claude):** Hunts bash-gatekeeper evasions, prompt-injection bypasses, OpenShell policy loopholes, and rollback/symlink bugs with exact `file:line` citations.<br>• **Stage 2 Repro Engineer:** Writes executable **RED** tests (`tests/audit<N>_repro.py`) against real oracles.<br>• **Real R710 Hardware Verification:** Captures sanitized iDRAC 6 `ipmitool` fixtures & dogfoods read-only IPMI polling on real R710 hardware. |
| **Person 3 — Operator UX, TUI, Discord, Docs & Demo Lead**<br>*(Teammate C + ChatGPT)* | Local Workstation | `clawops/tui.py`, `clawops/cli.py`, `openclaw/openclaw.json5`, `openclaw/skills/clawops-supervisor/SKILL.md`, `docs/DEMO_SCRIPT.md`, `docs/DEV_SUBMISSION_DRAFT.md`, `README.md`, demo video | • **Safely outside security boundaries** (no edits to OpenShell policies, Gatekeeper pre-filter, or mutation allowlists).<br>• Polishes **Rich TUI** (R730 + R710 + Headscale VPS panels, Gatekeeper verdict feed, `WAN2`/UPS banner) and **Discord approval cards** for `dangerous`/`out_of_scope` blocks.<br>• Produces the 2-minute split-screen demo video, DEV post, and OpenShell feedback survey. |

---

## 5. NuMos-Style 4-Stage Dogfooding Loop (Adapted from `src/numos`)

Directly adapted from NuMos's `DOGFOOD_TEAMWORK.md` (own prior project) with the same anti-mock and tamper-lock discipline:

1. **Stage 0 — Zero-Token Fuzzer (`tests/dogfood_fuzz.py --iters 500 --seed 0`):** Fuzzes `scrubber.py` (obfuscated IPs/Service Tags/prompt injections), `gatekeeper.py` (500+ randomized sneaky bash chains — asserts no false `safe` verdicts), `updater.py` (corrupt releases/broken policies/rollback replay), and `idrac` Redfish/IPMI parsers (malformed vendor payloads).
2. **Stage 1 — Read-Only Security Audit (Person 2 + Claude):** Audits live source + Stage 0 fuzz JSON; every finding requires `file:line`, concrete trigger, violated invariant, and severity.
3. **Stage 2 — Executable RED Repro (`tests/audit<N>_repro.py`):** Uses real external oracles only (real `openshell policy lint`, real `sim.homelab_sim`, real `git` repo, real R710 `ipmitool` outputs, live `openshell sandbox exec`). Confirmed **RED** before fix, then **SHA-256 tamper-locked**.
4. **Stage 3 — Fix & Unified CI Gate (`uv run python tests/ci_gate.py --fast --fuzz`):** Enforces unmodified audit test SHA-256s, runs `pytest -v`, all `audit*_repro.py`, `dogfood_fuzz.py`, `openshell policy lint openshell/*.yaml`, and a **Privacy/Secret Leak Check** (fails if real LAN IPs, Service Tags, or tokens appear in tracked files), plus `--live-openshell` and `--live-ollama` pre-demo gates.

---

## 6. 7-Day Execution Schedule (Dec 17 → Dec 24, 09:59 EET)

| Days | Dates | Person 1 (You + Antigravity) | Person 2 (Teammate B + Claude) | Person 3 (Teammate C + ChatGPT) |
| :--- | :--- | :--- | :--- | :--- |
| **Day 1–2** | Dec 17–18 | Pull `qwen2.5:3b`; build `gatekeeper.py`, `node_agent.py`, `adapters/headscale.py`, multi-vendor Redfish + R710 IPMI + RAID/UPS probes, `policy-headscale.yaml`, `dogfood_fuzz.py`, `ci_gate.py` | Capture sanitized R710 iDRAC 6 `ipmitool` outputs; run **Audit #1** on Gatekeeper, Scrubber & OpenShell policies; land RED `tests/audit1_repro.py` | Wire OpenClaw + Discord bot; upgrade Rich TUI (R730/R710/VPS/Gatekeeper panels); draft Discord approval cards |
| **Day 3–4** | Dec 19–20 | Fix Audit #1 RED tests; merge all 3 branches on `main`; run live OpenShell (`ALLOW`+`DENY`+`WAN2`+Headscale) & live `qwen2.5:3b` benchmarks; read-only dogfood on R730s + UniFi | Run **Audit #2** (red-team `clawops-node`, updater & bash evasions); verify read-only IPMI polling live on real **Dell R710** | End-to-end Discord walkthrough test; dry-run 2-minute demo script against full simulator fleet |
| **Day 5** | Dec 21 | **Feature Freeze.** Full `ci_gate.py --fast --fuzz --live-openshell --live-ollama`; verify reboot persistence + atomic self-update | Final security sign-off & privacy/secret scrub verification | Lock UI polish; test screen recording layout (1080p/1440p readable font sizes) |
| **Day 6** | Dec 22 | Review final README & architecture accuracy | Verify R710/multi-vendor screenshots/logs are 100% redacted | Record & edit 2-minute split-screen demo video; finalize DEV article |
| **Day 7** | Dec 23 | Final git tag & public GitHub repo check | Confirm DEV handle credited + verify public repo runs cleanly from fresh clone | Publish DEV post (`#openclawchallenge`), submit OpenShell feedback survey (`https://dev.to/survey/openshell-feedback-survey-9c7dbf60`) — **24 h buffer before Dec 24 09:59 EET** |
