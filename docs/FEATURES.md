# CCOPS Living Feature Spec & Hackathon Backlog

Tracks every feature required for the **DEV Community × OpenClaw Clawmas Challenge** (`A Clawmas Miracle` + `North Pole Security: NVIDIA OpenShell`).

- **P0:** Must ship & be verified before **Day 5 Feature Freeze (Dec 21)**.
- **P1:** High-impact bonus if P0 finishes early (Day 4).
- **P2:** Explicitly post-hackathon — do not scope-creep before Dec 24.

---

## P0 — Must-Have Core & Security Proof

| ID | Feature | Owner | Cross-Domain Deps | Executable Acceptance Check | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **P0-1** | **Tier-0 Collector, 40:1 Scrubber, Redactor & SQLite WAL** (RFC1918, tailnet, MAC, Service Tag, secret redaction + injection flagging; `0` LLM calls when healthy) | `@ChinoCappuchino` | None | `pytest tests/test_scrubber.py tests/test_policy_and_collector.py` + `tests/dogfood_fuzz.py` | **IN PR** (`feat/p1-security-core`) |
| **P0-2** | **NVIDIA OpenShell Hard Boundary** (`policy.yaml`, `policy-wan2-lockdown.yaml`, `Containerfile` `USER 1000:1000`, Landlock `/etc/shadow` deny, default-deny egress, iDRAC Reset `403`, live `WAN2` hot-reload) | `@ChinoCappuchino` | `@Xenocideplayer` (Audit) | `openshell policy lint openshell/*.yaml` + `./scripts/test-openshell-security.sh` (`9/9` + `0` reset hits) | **IN PR** (`feat/p1-security-core`, verified live) |
| **P0-3** | **Dual-WAN Update State Machine & Atomic In-Place Self-Updater** (`WAN2` defer, broken canary `v2` auto-rollback, atomic symlink swap, `policy lint` pre-check, `failed_revisions.json` anti-boot-loop) | `@ChinoCappuchino` | `@Xenocideplayer` (Audit) | `pytest tests/test_state_machine.py tests/test_updater.py` | **IN PR** (`feat/p1-security-core`) |
| **P0-4** | **3-Way Auto-Mode Command Gatekeeper (`qwen2.5:3b` CPU)** (deterministic un-trickable pre-filter + CPU `num_gpu=0` fail-closed judge returning `safe` / `dangerous` / `out_of_scope`; enforces `WAN2` & UPS `OB`) | `@ChinoCappuchino` | `@Xenocideplayer` (Red-team bypass audit), `@keebler3232` (CLI/Discord cards) | `pytest tests/test_gatekeeper.py` + `tests/dogfood_fuzz.py` (`0` false `safe`) + live `qwen2.5:3b` CPU check | **IN PR** (live `3b` benchmark next) |
| **P0-5** | **Multi-Vendor / Multi-Gen Read-Only BMC Support** (auto-discovering Redfish for Dell iDRAC 7/8/9, HPE iLO 4/5/6, Supermicro X11+, OpenBMC + strictly read-only IPMI v2.0 `ipmitool` for Dell R710 iDRAC 6) | `@ChinoCappuchino` + `@Xenocideplayer` | `@Xenocideplayer` captures sanitized R710 `ipmitool` fixtures in `tests/fixtures/` | `pytest tests/test_adapters.py` + real sanitized R710 fixture test | **IN PR** (R710 fixture capture pending) |
| **P0-6** | **Headscale Mesh + Remote VPS `clawops-node` Daemon** (read-only `GET /api/v1/node`, `tailscale0`-bound typed REST daemon with zero `/exec`, `policy-headscale.yaml`, `deploy/headscale/acl.hujson`) | `@ChinoCappuchino` | `@Xenocideplayer` (`sim/homelab_sim.py` integration) | `pytest tests/test_node_agent.py tests/test_adapters.py` + `openshell policy lint openshell/policy-headscale.yaml` | **IN PR** (`feat/p1-security-core`) |
| **P0-7** | **NuMos-Style 4-Stage Audit & CI Gate** (`audit_lock.py`, `privacy_scan.py`, `dogfood_fuzz.py`, `ci_gate.py`, `.github/workflows/ci.yml`, Audit #1 & #2 RED repros → locked fixes) | `@Xenocideplayer` + `@ChinoCappuchino` | All PRs | `uv run python tests/ci_gate.py --fast --fuzz` green after Audit #1 & #2 | **IN PROGRESS** (Audit #1 starts after P1 merge) |
| **P0-8** | **OpenClaw + Discord Operator Flow & Rich TUI v2** (`openclaw.json5` with `openshell` backend, Discord status/update/Gatekeeper approval cards, Rich TUI showing R730/R710/Headscale/Gatekeeper/WAN2) | `@keebler3232` | Uses `GatekeeperVerdict` & `TargetHealth` from P1 | `uv run clawops tui --once` + live Discord bot walkthrough | **STARTER PUSHED** (`feat/p3-ux-starter`) |
| **P0-9** | **Boot Persistence (`systemd --user` + linger)** | `@ChinoCappuchino` | None | `./scripts/install-services.sh` + verify `Linger=yes` & enabled units | **IN PR** (`feat/p1-security-core`) |
| **P0-10** | **Hackathon Submission Package** (2-min split-screen demo video, polished `README.md`, public GitHub repo privacy-clean, DEV post `#openclawchallenge` crediting all 3 handles, OpenShell feedback survey) | `@keebler3232` (Lead) + All | Feature freeze Dec 21 | Published on DEV + survey submitted by **Dec 23** | **TODO** (starter docs on `feat/p3-ux-starter`) |

---

## P1 — High-Impact Polish (If Ahead of Schedule by Day 4)

| ID | Feature | Owner | Acceptance Check | Status |
| :--- | :--- | :--- | :--- | :--- |
| **P1-1** | **Live UPS On-Battery (`upsc`) Collector Gate** (auto-triggers OpenShell `policy-wan2-lockdown.yaml` when UPS reports `OB`) | `@ChinoCappuchino` | Unit test + collector integration (`storage_power.py` parser already built) | Parser done |
| **P1-2** | **PERC / MegaRAID & NVMe SMART Collector Opt-In** (surfaces degraded RAID VD / BBU / SMART wear in TUI) | `@ChinoCappuchino` + `@keebler3232` | Unit test + TUI row rendering (`storage_power.py` parsers already built) | Parsers done |
| **P1-3** | **Live Federated Remote OpenShell Gateway over Headscale mTLS (`:17670`)** | `@ChinoCappuchino` + `@Xenocideplayer` | `openshell --gateway vps1 status` connected over `tailscale0` | Planned |

---

## P2 — Post-Hackathon Backlog (Out of Scope Until After Dec 24)

- SNMP v2c/v3 read-only switch & rack PDU adapter
- OPNsense / pfSense / MikroTik RouterOS WAN-gate adapters
- TrueNAS SCALE/CORE & Synology DSM storage API adapters
- Kubernetes / k3s node supervisor integration
