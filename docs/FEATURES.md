# CCOPS Living Feature Spec & Hackathon Backlog

Tracks every feature required for the **DEV Community × OpenClaw Clawmas Challenge** (`A Clawmas Miracle` + `North Pole Security: NVIDIA OpenShell`).

- **P0:** Must ship & be verified before **Day 5 Feature Freeze (Dec 21)**.
- **P1:** High-impact bonus if P0 finishes early (Day 4).
- **P2:** Explicitly post-hackathon — do not scope-creep before Dec 24.

---

## P0 — Must-Have Core & Security Proof

| ID | Feature | Owner | Cross-Domain Deps | Executable Acceptance Check | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **P0-1** | **Tier-0 Collector, 40:1 Scrubber, Redactor & SQLite WAL** (RFC1918, tailnet, MAC, Service Tag, secret/URL/PEM/AWS redaction + injection flagging; `0` LLM calls when healthy) | `@ChinoCappuchino` | None | `pytest tests/test_scrubber.py tests/test_policy_and_collector.py` + `tests/dogfood_fuzz.py` | **MERGED** (`main`, Audits #2/#8/#9) |
| **P0-2** | **NVIDIA OpenShell Hard Boundary** (`policy.yaml`, `policy-wan2-lockdown.yaml`, `Containerfile` digest-pinned `USER 1000:1000`, `landlock: hard_requirement`, `/etc/shadow` deny, default-deny egress, iDRAC Reset & P3/P4 `403`, live `WAN2` hot-reload) | `@ChinoCappuchino` | `@Xenocideplayer` (Audit) | `openshell policy lint openshell/*.yaml` + `./scripts/test-openshell-security.sh` (`12/12` + `0` blocked host hits) | **MERGED** (`main`, Audit #3 verified live) |
| **P0-3** | **Dual-WAN Update State Machine & Atomic In-Place Self-Updater** (`WAN2` defer, broken canary `v2` auto-rollback, atomic symlink swap, `policy lint` pre-check, `failed_revisions.json` anti-boot-loop) | `@ChinoCappuchino` | `@Xenocideplayer` (Audit) | `pytest tests/test_state_machine.py tests/test_updater.py` | **MERGED** (`main`, Audit #5 verified) |
| **P0-4** | **3-Way Auto-Mode Command Gatekeeper (`qwen2.5:3b` CPU)** (deterministic pre-filter (red-teamed across 14 audits) + CPU `num_gpu=0` fail-closed judge returning `safe` / `dangerous` / `out_of_scope`; enforces `WAN2` & UPS `OB`) | `@ChinoCappuchino` | `@Xenocideplayer` (Red-team bypass audit), `@keebler3232` (CLI/Discord cards) | `pytest tests/test_gatekeeper.py` + `tests/dogfood_fuzz.py` (no false `safe` found in fuzz runs) + live `qwen2.5:3b` CPU check | **MERGED** (`main`, Audit #1 + 60 fresh probes clean) |
| **P0-5** | **Multi-Vendor / Multi-Gen Read-Only BMC Support** (auto-discovering Redfish for Dell iDRAC 7/8/9, HPE iLO 4/5/6, Supermicro X11+, OpenBMC + strictly read-only IPMI v2.0 `ipmitool` for Dell R710 iDRAC 6) | `@ChinoCappuchino` + `@Xenocideplayer` | Synthetic fixtures in tests; sanitized real captures optional | `pytest tests/test_adapters.py` (synthetic fixtures; real R710 captures optional) | **MERGED** (`main`, Audit #6 verified; real R710 captures not included) |
| **P0-6** | **Headscale Mesh + Remote VPS `clawops-node` Daemon** (read-only `GET /api/v1/node`, `tailscale0`-bound typed REST daemon with zero `/exec`, serialized `PackageInstallerRunner` with auto-rollback, `policy-headscale.yaml`, `deploy/headscale/acl.hujson`) | `@ChinoCappuchino` | `@Xenocideplayer` (`sim/homelab_sim.py` integration) | `pytest tests/test_node_agent.py tests/test_adapters.py` + `openshell policy lint openshell/policy-headscale.yaml` | **MERGED** (`main`, Audits #4 & #7 verified) |
| **P0-7** | **NuMos-Style 4-Stage Audit & CI Gate** (`audit_lock.py`, `privacy_scan.py`, `dogfood_fuzz.py`, `ci_gate.py`, `.github/workflows/ci.yml`, Audits #1–#14 RED repros → locked fixes) | `@Xenocideplayer` + `@ChinoCappuchino` | All PRs | `uv run python tests/ci_gate.py --fast --fuzz` green across all locked repros | **MERGED** (`main`; audits #1–#14 fixed and locked) |
| **P0-8** | **OpenClaw + Discord Operator Flow & Rich TUI v2** (`openclaw.json5` with `openshell` backend, Discord status/update/Gatekeeper approval cards, Rich TUI showing R730/R710/Headscale/Gatekeeper/WAN2) | `@keebler3232` | Uses `GatekeeperVerdict` & `TargetHealth` from P1 | `uv run clawops tui --once` + live Discord bot walkthrough | **MERGED** (`main`; Discord cards are unsent previews (`chat --discord-preview`), the Discord channel in `openclaw.json5` is disabled, and no live Discord walkthrough or Discord approval path exists yet) |
| **P0-9** | **Boot Persistence (`systemd --user` + linger)** | `@ChinoCappuchino` | None | `./scripts/install-services.sh` + verify `Linger=yes` & enabled units | **MERGED** (scripts landed; live host install pending) |
| **P0-10** | **Hackathon Submission Package** (2-min split-screen demo video, polished `README.md`, public GitHub repo privacy-clean, DEV post `#openclawchallenge` crediting all 3 handles, OpenShell feedback survey) | `@keebler3232` (Lead) + All | Feature freeze Dec 21 | Published on DEV + survey submitted by **Dec 23** | **TODO** (drafts in `docs/DEV_SUBMISSION_DRAFT.md` and `docs/DEV_SETUP_SECTION.md`) |

---

## P1 — High-Impact Polish (If Ahead of Schedule by Day 4)

| ID | Feature | Owner | Acceptance Check | Status |
| :--- | :--- | :--- | :--- | :--- |
| **P1-1** | **Live UPS On-Battery (`upsc`) Collector Gate** (auto-triggers OpenShell `policy-wan2-lockdown.yaml` when UPS reports `OB`) | `@ChinoCappuchino` | Unit test + collector integration (`UpsAdapter` + `CollectorEngine` lockdown hook) | **MERGED** (`main`, wired + tested) |
| **P1-2** | **PERC / MegaRAID & NVMe SMART Collector Opt-In** (surfaces degraded RAID VD / BBU / SMART wear in TUI) | `@ChinoCappuchino` + `@keebler3232` | Unit test + collector integration (`StorageAdapter` wired) | **MERGED** (`main`, wired + tested) |
| **P1-3** | **Live Federated Remote OpenShell Gateway over Headscale mTLS (`:17670`)** | `@ChinoCappuchino` + `@Xenocideplayer` | `openshell --gateway vps1 status` connected over `tailscale0` | Planned |
| **P1-4** | **Local web dashboard, device discovery and `clawops setup`, no simulated fallback, approval queue and `doctor`, GUI settings and accessibility, OS plugins, `clawops-probe`** (stacked PRs 21 to 26, see [MERGE_ORDER.md](MERGE_ORDER.md)) | `@keebler3232` (UX review) + all | `uv run python tests/ci_gate.py --fast --fuzz`; [GUI.md](GUI.md), [DISCOVERY.md](DISCOVERY.md), [OS_PLUGINS.md](OS_PLUGINS.md), [PROBE.md](PROBE.md) | **In review** (PRs 21 to 26 open; not run against real hardware) |

---

## P2 — Post-Hackathon Backlog (Out of Scope Until After Dec 24)

- SNMP v2c/v3 read-only switch & rack PDU adapter
- OPNsense / pfSense / MikroTik RouterOS WAN-gate adapters
- TrueNAS SCALE/CORE & Synology DSM storage API adapters
- Kubernetes / k3s node supervisor integration
