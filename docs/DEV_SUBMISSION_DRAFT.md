---
title: "ClawOps: Autonomous Homelab & Workstation Supervisor Hardened by NVIDIA OpenShell"
published: false
tags: openclawchallenge, openshell, homelab, ai
---

*This is a submission for the **DEV Community × OpenClaw Clawmas Challenge** — **A Clawmas Miracle** & **North Pole Security: Best Implementation of NVIDIA OpenShell**.*

## What I Built

Running real services for real users on two **Dell PowerEdge R730** servers (Proxmox VE + Dell iDRAC 8) behind a **UniFi Dual-WAN** router means two things:
1. **Uptime matters** — broken updates should roll themselves back automatically, and maintenance should never fire when the network has failed over to backup ISP (`WAN2`).
2. **Trust boundaries are non-negotiable** — an AI supervisor reading untrusted server logs must *never* be able to exfiltrate secrets or POST `ComputerSystem.Reset` (`ForceOff`) to an iDRAC controller, even if prompt-injected.

**ClawOps** is an autonomous, 100% local Homelab & Linux Workstation Supervisor designed around a **3-Tier Zero-Waste Architecture** and an **NVIDIA OpenShell** Landlock + L7 REST sandbox:

- **Tier 0 — Deterministic Collector (`< 40 MiB` RAM, `0` LLM tokens when healthy):** Polls Proxmox VE (CPU/RAM/ZFS/updates), read-only Dell iDRAC 8 Redfish (thermals/power/fans/SEL), UniFi Dual-WAN state, and real local Linux workstation telemetry (`systemctl --failed`, `sensors -j`, disk, `journalctl`). Deduplicates noisy log storms (`40:1`), redacts RFC1918 IPs, MAC addresses, Dell Service Tags, and secrets, and tags prompt-injection payloads before any LLM sees them.
- **Tier 1 — CPU-Only Local Triage Elf (`qwen2.5:1.5b`, `num_gpu: 0`, `keep_alive: 60s`):** Invoked strictly on anomalies to produce structured JSON incident briefs on CPU—keeping the discrete GPU at `0%` VRAM and unloading automatically after 60 seconds.
- **Tier 2 — OpenClaw Supervisor inside NVIDIA OpenShell (`qwen2.5:14b`):** Handles Discord operator commands, Dual-WAN-gated canary updates (`PREFLIGHT -> SNAPSHOT_STAGE -> APPLY -> VERIFY -> COMMIT / AUTO-ROLLBACK`), and incident escalations inside a strict `openshell/policy.yaml` sandbox.
- **Operations-Grade Persistence & Atomic Self-Updates:** Boots automatically after reboot via `systemd --user` + `loginctl enable-linger`, and updates itself in place using release directories + atomic `os.replace` symlink swaps, pre-swap `openshell policy lint`, post-swap health verification, automatic rollback, and an anti-boot-loop `failed_revisions.json` blacklist.

## Demo Video

*(Embed your 2-minute demo video here following `docs/DEMO_SCRIPT.md`)*

## How I Used NVIDIA OpenShell (North Pole Security)

ClawOps treats **NVIDIA OpenShell** as a hard, out-of-process security boundary rather than relying on prompt instructions alone:

| Threat | OpenShell Enforcement Mechanism | Verified Result |
| :--- | :--- | :--- |
| Prompt-injected log tells agent to `cat /etc/shadow` or read `~/.ssh` | Landlock LSM `filesystem_policy` (strict read-only system paths; `/sandbox` + `/tmp` RW only) | **BLOCKED** (`PermissionError`) |
| Agent attempts to exfiltrate logs/secrets to `https://example.com` | Default-deny egress proxy (only explicit homelab endpoints + Discord webhook allowed) | **BLOCKED** |
| Agent attempts `POST .../Actions/ComputerSystem.Reset` (`ForceOff`) on Dell R730 iDRAC 8 | L7 REST `protocol: rest` + `enforcement: enforce` allowing `GET /*/redfish/v1/**` ONLY | **BLOCKED** (`0` reset hits reached mock iDRAC) |
| UniFi fails over to backup ISP (`WAN2`) mid-session | Dynamic hot-reload via `openshell policy set --policy openshell/policy-wan2-lockdown.yaml --wait` revoking `POST /canary/deploy` live | **BLOCKED** (`GET /canary/health` stays `200 OK`, `POST /canary/deploy` denied) |

### Key OpenShell Lessons Learned (Real-World Linux / Nobara 44 + Podman)
- Built a dedicated non-root `openshell/Containerfile` (`USER 1000:1000`) because OpenShell strictly enforces non-root workload identities matching the pinned image, and added the exact resolved Python binary (`/usr/local/bin/python3.12`) plus minimal read-only resolver files (`/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/services`) to Landlock `read_only` while keeping `/etc/shadow` and `~/.ssh` completely inaccessible.
- Discovered that OpenShell routes policy-allowed L7 traffic through its synthetic DNS (`127.0.0.53` -> `198.18.0.x`) and blocks direct non-proxy connections with `EACCES`. Because Podman maps `host.containers.internal` straight to the host LAN IP in `/etc/hosts` (bypassing `127.0.0.53`), targeting OpenShell's `host.openshell.internal` alias paired with RFC1918 `allowed_ips` routes homelab traffic cleanly through OpenShell's L7 REST inspector (`200 OK` on `GET` iDRAC thermal right beside `HTTP 403 Forbidden` on `POST ComputerSystem.Reset`).
- Validated both policies offline in CI and before every atomic self-update with `openshell policy lint`.

## Verified Benchmarks & Test Coverage

- **Unit & Integration Tests (`uv run pytest -v`):** 15/15 passing in `< 0.6s` (scrubber dedup & redaction, Proxmox/iDRAC8/UniFi/workstation adapters, hard `MutationRefusedError` allowlist, Dual-WAN update deferral & canary auto-rollback, atomic git self-update + rollback + anti-boot-loop blacklist, CPU-only Ollama triage + injection-escalation invariant, and offline `openshell policy lint`).
- **Live Tier-1 CPU Ollama Benchmark:** `qwen2.5:1.5b` verified via `ollama ps` at **`100% CPU` / `0% GPU VRAM`**, **`1.1 GB` RAM**, `60s` auto-unload, `1.84s` warm triage latency, `40:1` log compression.
- **Zero-LLM Idle Path:** Confirmed `0` Ollama calls when all targets are healthy.

## Code Repository

*(Add your public GitHub repository link here)*

---

> **Submission Checklist (Delete before publishing):**
> - [ ] Public GitHub repo pushed (confirm zero `.env`, `clawops.local.yaml`, real LAN IPs, or Service Tags)
> - [ ] 2-minute demo video uploaded & embedded
> - [ ] Required OpenShell feedback survey completed: https://dev.to/survey/openshell-feedback-survey-9c7dbf60
> - [ ] Published before **Thursday, Dec 24, 2026 at 09:59 EET** (`Dec 23, 2026 11:59 PM PT`)
