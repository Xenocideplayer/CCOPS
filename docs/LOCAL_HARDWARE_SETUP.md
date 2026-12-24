# Local Real-Hardware Testing Guide (R730 Proxmox + iDRAC 8 + UniFi + OpenClaw)

Run **OpenClaw + NVIDIA OpenShell** right on your workstation while connecting **read-only** to your real Dell PowerEdge R730s & UniFi Dual-WAN, and performing **strictly allowlisted installs/upgrades with auto-rollback** on a staging target.

> **Privacy Rule:** `config/clawops.local.yaml`, `openshell/policy.local*.yaml`, and `~/.config/clawops/secrets.env` are all outside git or gitignored. Never commit real LAN IPs, Service Tags, MACs, or tokens.

> **Status:** the CCOPS dashboard has read a real R730 homelab (Proxmox, iDRAC 8, UniFi and a USB UPS) from outside OpenShell. The steps on this page have not been checked end to end, and the sandboxed OpenClaw agent has not been connected to live readings. Record real results with [HARDWARE_TESTING.md](HARDWARE_TESTING.md).

---

## Step 1 — Install OpenClaw Locally (Provisions Node 24+)
```bash
curl -fsSL https://openclaw.ai/install.sh | bash
openclaw --version
```
During onboarding, pick **Ollama** (`http://127.0.0.1:11434`, model `qwen2.5:14b`) and skip Discord for now (you can enable OpenClaw's built-in Discord channel anytime later).

---

## Step 2 — Create Least-Privilege Read-Only Hardware Credentials

1. **Dell R730 Proxmox VE (Read-Only `PVEAuditor` Token):**
   On each Proxmox node (or cluster):
   ```bash
   pveum user add clawops@pve --comment "CCOPS read-only auditor"
   pveum aclmod / -user clawops@pve -role PVEAuditor
   pveum user token add clawops@pve ro --privsep 1
   ```
2. **Dell R730 iDRAC 8 (Read-Only Redfish User):**
   In iDRAC 8 UI → *iDRAC Settings → User Authentication → Local Users*: create a user with **Read Only** role (Login to iDRAC only; **zero** Server Control / Power / BIOS privileges).
3. **UniFi Controller (Read-Only API Key):**
   In UniFi OS → *Control Plane → Integrations*: create a read-only API key for Dual-WAN status polling.

Store secrets in `~/.config/clawops/secrets.env` (`chmod 600`):
```bash
mkdir -p ~/.config/clawops
cat > ~/.config/clawops/secrets.env <<'EOF'
export PROXMOX_TOKEN_ID="clawops@pve!ro"
export PROXMOX_TOKEN_SECRET="replace-me"
export BMC_USER="clawops-ro"
export BMC_PASS="replace-me"
export UNIFI_API_KEY="replace-me"
export CLAWOPS_NODE_TOKEN="replace-with-random-hex"
EOF
chmod 600 ~/.config/clawops/secrets.env
```

These are the built-in default variable names, which one target of each kind can use. For a second Proxmox host or BMC with its own login, use per-target names that start with `CLAWOPS_` (for example `CLAWOPS_R730_2_BMC_PASS`); other names are refused (see "Secret variable names" in [SETUP_AND_USAGE.md](SETUP_AND_USAGE.md)).

---

## Step 3 — Create Gitignored `config/clawops.local.yaml` & Render OpenShell Policies

1. Easiest: run `clawops setup` and let it find your devices ([DISCOVERY.md](DISCOVERY.md)). Or copy the example config and fill in your real LAN hostnames (or private IPs):
   ```bash
   cp config/clawops.example.yaml config/clawops.local.yaml
   ```
   `mode` is always `live`. Add your `proxmox_targets`, `idrac_targets` (`transport: redfish`), `unifi`, and any staging `remote_nodes` running `clawops-node`.
2. Render and offline-lint your gitignored local OpenShell policies:
   ```bash
   uv run python scripts/render-local-policy.py --config config/clawops.local.yaml
   ```
   This generates and lints:
   - `openshell/policy.local.yaml` (`GET`-only on Proxmox, iDRAC 8, UniFi; scoped `POST /v1/maintenance/{install,upgrade,restart}` ONLY on `remote_nodes`)
   - `openshell/policy.local-wan2-lockdown.yaml` (revokes all `POST` mutations during `WAN2` failover or UPS on-battery)

---

## Step 4 — Test Real Read-Only Hardware Reporting
```bash
source ~/.config/clawops/secrets.env
CLAWOPS_CONFIG=config/clawops.local.yaml uv run python -c '
from clawops.collector import CollectorEngine
from clawops.config import load_config
from clawops.store import StateStore
cfg = load_config()
rep = CollectorEngine(cfg, StateStore(cfg.storage.data_dir)).poll_once(enable_llm_triage=False)
for s in rep.snapshots:
    print(f"[{s.status.value.upper():8}] {s.target_id} ({s.source}): {s.summary}")
'
```

---

## Step 5 — Run Your First Safe Scoped Install + Rollback on a Staging Target

On a **dedicated staging LXC/VM** (or local test container), run `clawops-node` bound strictly to its Headscale `100.64.x.x` or private LAN IP (`CLAWOPS_NODE_PACKAGES` is the allowlist of what may be installed):
```bash
CLAWOPS_NODE_NAME=r730-staging-lxc \
CLAWOPS_NODE_BIND=<tailnet-or-lan-ip> \
CLAWOPS_NODE_ALLOW_LAN_BIND=1 \
CLAWOPS_NODE_PACKAGES="htop,jq,btop" \
CLAWOPS_NODE_TOKEN="<same-token-as-secrets.env>" \
uv run clawops-node
```
From your workstation (inside OpenShell with `openshell/policy.local.yaml`), test a dry-run install first, then a real scoped install:
```bash
# 1. Dry-run (0 changes):
curl -fsS -X POST http://<staging-host>:18445/v1/maintenance/install \
  -H "Authorization: Bearer ${CLAWOPS_NODE_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"package":"htop","dry_run":true}'

# 2. Real allowlisted install (records pre-state, installs via dnf/apt, verifies, auto-rolls back on failure):
curl -fsS -X POST http://<staging-host>:18445/v1/maintenance/install \
  -H "Authorization: Bearer ${CLAWOPS_NODE_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"package":"htop","dry_run":false}'

# 3. Non-allowlisted package is refused with HTTP 403:
curl -i -X POST http://<staging-host>:18445/v1/maintenance/install \
  -H "Authorization: Bearer ${CLAWOPS_NODE_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"package":"nmap"}'
```
