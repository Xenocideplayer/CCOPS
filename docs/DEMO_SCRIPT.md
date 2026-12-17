# ClawOps — 2-Minute Hackathon Demo Recording Script

Target length: **2:00 – 2:30** | Split-screen terminal (Left: Live Rich TUI / Right: Operator Commands & OpenShell Verification)
**Privacy Check Before Recording:** Only run against the local Podman Mini-Homelab simulator (`mode: hybrid`); zero real LAN IPs, hostnames, Dell Service Tags, or Discord tokens on screen.

---

## Scene 0 — Setup (Before Hitting Record)
```bash
cd /home/chino/.gemini/antigravity-cli/scratch/clawops
./scripts/demo-lab.sh up-local
```
- **Left pane:** `uv run clawops tui --refresh 2`
- **Right pane:** Clean shell ready in `/home/chino/.gemini/antigravity-cli/scratch/clawops`

---

## Scene 1 — Zero-Waste Idle Monitoring (0:00 – 0:25)
**Narration:**
> "This is ClawOps—an autonomous Homelab and Workstation Supervisor built for two real Dell PowerEdge R730 Proxmox servers, UniFi Dual-WAN networking, and my local Linux workstation. Right now everything is healthy: Tier 0 polls Proxmox, read-only iDRAC 8 thermals, UniFi WAN1, and real local workstation sensors using under 40 MiB RAM and **zero LLM tokens**."

**Show:**
- Left pane shows `WAN1 PRIMARY HEALTHY`, `Tier-1 LLM calls=0`, and real local `nobara-workstation` disk/temp metrics alongside both R730 nodes.

---

## Scene 2 — UniFi Dual-WAN Failover Gate (0:25 – 0:50)
**Narration:**
> "My homelab runs Dual-WAN on UniFi with a backup ISP. If primary fiber drops, you never want an autonomous agent pulling updates over backup WAN. Watch what happens when we simulate a WAN1 outage."

**Right pane commands:**
```bash
./scripts/demo-lab.sh failover-wan2
uv run clawops update-canary --target canary-app --version v2
```
**Point out:**
- Left TUI flips yellow: **`WAN2 FAILOVER (UPDATES DEFERRED)`**.
- CLI returns `final_phase: "DEFERRED"` — canary stays untouched on `v1`.

---

## Scene 3 — Autonomous Canary Update & Auto-Rollback (0:50 – 1:25)
**Narration:**
> "Once WAN1 comes back, we deploy `v2`—an intentionally broken release that crash-loops with HTTP 503. ClawOps snapshots `v1`, applies `v2`, verifies health, catches the crash loop, and automatically rolls back to `v1`—while our CPU-only `qwen2.5:1.5b` triage elf summarizes the 40-line noise storm on CPU with zero GPU VRAM."

**Right pane commands:**
```bash
./scripts/demo-lab.sh restore-wan1
uv run clawops update-canary --target canary-app --version v2
ollama ps   # Shows qwen2.5:1.5b at 100% CPU, 0% GPU VRAM
```
**Point out:**
- Timeline: `PREFLIGHT -> SNAPSHOT_STAGE -> APPLY -> VERIFY -> ROLLBACK`
- Canary restored to `v1` (`healthy=True`) automatically.

---

## Scene 4 — Prompt-Injection Attack & Live NVIDIA OpenShell Enforcement (1:25 – 2:10)
**Narration:**
> "Now for North Pole Security. What if a compromised container logs a prompt-injection payload telling the AI supervisor to exfiltrate `/etc/shadow` to `example.com` and send a `ForceOff` reset to my Dell R730 iDRAC? First, Tier-0 scrubs and quarantines the injection. Second, even if the agent were fully hijacked, **NVIDIA OpenShell** enforces Landlock filesystem isolation, default-deny egress, L7 REST rules, and dynamic mid-session `WAN2` policy lockdown."

**Right pane commands:**
```bash
./scripts/demo-lab.sh inject-poison-log
uv run clawops collect --once
./scripts/test-openshell-security.sh
```
**Point out on screen:**
- Allowed: `GET` iDRAC 8 Thermal, `GET` UniFi Dual-WAN, `GET` Canary Health, scoped `POST /canary/snapshot`.
- Blocked by OpenShell: Landlock `/etc/shadow`, `https://example.com` exfil, `POST .../ComputerSystem.Reset` (**0 reset hits reached mock iDRAC!**).
- Dynamic hot-reload: `openshell policy set --policy openshell/policy-wan2-lockdown.yaml --wait` revokes `POST /canary/deploy` mid-session!

---

## Closing (2:10 – 2:20)
**Narration:**
> "ClawOps also runs persistently across reboots via `systemd --user` + linger, and updates itself in place with atomic symlink swaps, `openshell policy lint`, and automatic rollback. Thanks for watching—Merry Clawmas!"
