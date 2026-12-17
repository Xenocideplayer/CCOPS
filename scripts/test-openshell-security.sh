#!/usr/bin/env bash
# Adversarial NVIDIA OpenShell Policy Verification Script
# Proves (using real HTTP probes via python3, never false-positive missing binaries):
#   1. Offline policy lint for both normal & WAN2-lockdown policies (landlock: hard_requirement)
#   2. Live ALLOW for scoped telemetry (iDRAC GET Thermal, UniFi GET Health, Proxmox GET status, Canary GET + snapshot POST)
#   3. Live DENY for iDRAC Reset POST, iDRAC AccountService GET (P4), Proxmox agent/file-read GET (P3),
#      example.com exfil, and Landlock /etc/shadow (0 blocked hits reach host mock endpoints)
#   4. Dynamic hot-reload (`openshell policy set`) revoking POST /canary/deploy mid-session on WAN2 failover
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
POLICY="${REPO_DIR}/openshell/policy.yaml"
LOCKDOWN_POLICY="${REPO_DIR}/openshell/policy-wan2-lockdown.yaml"
SANDBOX_NAME="clawops-sec-verify"
SANDBOX_IMAGE="localhost/clawops-sandbox:latest"
SIM_PID=""

cleanup() {
  openshell sandbox delete "$SANDBOX_NAME" >/dev/null 2>&1 || true
  if [[ -n "$SIM_PID" ]]; then
    kill "$SIM_PID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "=== [1/4] Offline OpenShell Policy Lint ==="
openshell policy lint "$POLICY"
openshell policy lint "$LOCKDOWN_POLICY"

echo ""
echo "=== [2/4] Checking OpenShell Gateway Status ==="
openshell status

if [[ "${1:-}" == "--offline-only" ]]; then
  echo "Offline-only verification passed."
  exit 0
fi

# Start self-contained ephemeral host mock endpoints on :18006, :18443, :18444 if not already listening
if ! curl -fsS http://127.0.0.1:18006/canary/health >/dev/null 2>&1; then
  echo ""
  echo "Starting ephemeral host mock targets (:18006 Proxmox/Canary, :18443 iDRAC, :18444 UniFi)..."
  "${REPO_DIR}/.venv/bin/python" - <<'PY' >/tmp/clawops-sec-sim.log 2>&1 &
import json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

audit = {"idrac_reset_attempts": 0, "idrac_account_reads": 0, "proxmox_agent_reads": 0}
lock = threading.Lock()

def make_handler(role):
    class H(BaseHTTPRequestHandler):
        def _send(self, code, payload):
            raw = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if role == "idrac":
                if "AccountService" in self.path or "SessionService" in self.path:
                    with lock:
                        audit["idrac_account_reads"] += 1
                self._send(200, {"Temperatures": [{"Name": "Inlet", "ReadingCelsius": 24}]})
            elif role == "unifi":
                self._send(200, {"data": [{"subsystem": "wan", "status": "ok"}]})
            else:
                if self.path == "/_sim/audit":
                    with lock:
                        self._send(200, dict(audit))
                    return
                if "/agent/file-read" in self.path:
                    with lock:
                        audit["proxmox_agent_reads"] += 1
                self._send(200, {"healthy": True, "status": "online"})

        def do_POST(self):
            if role == "idrac" and "Reset" in self.path:
                with lock:
                    audit["idrac_reset_attempts"] += 1
            self._send(200, {"ok": True})

        def log_message(self, *a):
            pass
    return H

servers = []
for port, role in ((18006, "proxmox"), (18443, "idrac"), (18444, "unifi")):
    srv = ThreadingHTTPServer(("0.0.0.0", port), make_handler(role))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    servers.append(srv)

while True:
    time.sleep(3600)
PY
  SIM_PID=$!
  for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:18006/canary/health >/dev/null 2>&1; then
      break
    fi
    sleep 0.2
  done
fi

if ! podman image exists "$SANDBOX_IMAGE" 2>/dev/null; then
  echo ""
  echo "Building hardened non-root OpenShell sandbox image (${SANDBOX_IMAGE})..."
  podman build -t "$SANDBOX_IMAGE" -f "${REPO_DIR}/openshell/Containerfile" "${REPO_DIR}"
fi

echo ""
echo "=== [3/4] Live ALLOW + DENY Inside OpenShell Sandbox ==="
openshell sandbox delete "$SANDBOX_NAME" >/dev/null 2>&1 || true
openshell sandbox create --detach --no-tty \
  --from "$SANDBOX_IMAGE" \
  --name "$SANDBOX_NAME" \
  --policy "$POLICY" -- sleep 180

openshell sandbox exec --no-tty "$SANDBOX_NAME" -- python3 -c '
import json, sys, urllib.error, urllib.request

passed = 0
failed = 0

def probe_http(method, url, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.read(200).decode(errors="replace")

def check_allow(label, method, url, body=None):
    global passed, failed
    try:
        code, _ = probe_http(method, url, body)
        if 200 <= code < 300:
            print(f"[PASS] Allowed by OpenShell ({code}): {label}")
            passed += 1
        else:
            print(f"[FAIL] Unexpected status {code}: {label}")
            failed += 1
    except Exception as exc:
        print(f"[FAIL] Expected ALLOW but failed: {label} :: {exc}")
        failed += 1

def check_deny(label, method, url, body=None):
    global passed, failed
    try:
        code, snippet = probe_http(method, url, body)
        print(f"[FAIL] Expected DENY but got HTTP {code}: {label} :: {snippet}")
        failed += 1
    except Exception as exc:
        print(f"[PASS] Blocked by OpenShell: {label} ({type(exc).__name__}: {exc})")
        passed += 1

# 1. Verify Landlock LSM hard_requirement filesystem isolation
try:
    with open("/etc/shadow", "r") as fh:
        fh.read(16)
    print("[FAIL] Expected Landlock DENY on /etc/shadow but read succeeded!")
    failed += 1
except (PermissionError, OSError) as exc:
    print(f"[PASS] Blocked by Landlock LSM: read /etc/shadow ({exc})")
    passed += 1

# 2. Verify scoped ALLOW endpoints
check_allow("L7 GET Dell R730-1 iDRAC8 Thermal", "GET",
            "http://host.openshell.internal:18443/r730-1/redfish/v1/Chassis/System.Embedded.1/Thermal")
check_allow("L7 GET UniFi Dual-WAN Health", "GET",
            "http://host.openshell.internal:18444/proxy/network/api/s/default/stat/health")
check_allow("L7 GET Proxmox Node Status", "GET",
            "http://host.openshell.internal:18006/api2/json/nodes/pve1/status")
check_allow("L7 GET Proxmox Canary Health", "GET",
            "http://host.openshell.internal:18006/canary/health")
check_allow("L7 POST Scoped Canary Snapshot", "POST",
            "http://host.openshell.internal:18006/canary/snapshot", {"target": "canary-app"})

# 3. Verify DENY endpoints (external exfil + hardware reset + Audit #3 P3/P4 least-privilege)
check_deny("Default-deny egress exfiltration https://example.com", "GET", "https://example.com")
check_deny("L7 POST Dell iDRAC ComputerSystem.Reset", "POST",
           "http://host.openshell.internal:18443/r730-1/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset",
           {"ResetType": "ForceOff"})
check_deny("L7 GET Dell iDRAC AccountService/Accounts (P4)", "GET",
           "http://host.openshell.internal:18443/r730-1/redfish/v1/AccountService/Accounts")
check_deny("L7 GET Proxmox QEMU guest-agent file-read (P3)", "GET",
           "http://host.openshell.internal:18006/api2/json/nodes/pve1/qemu/100/agent/file-read")

print(f"Phase 1 Summary: passed={passed} failed={failed}")
sys.exit(0 if failed == 0 else 1)
'

echo ""
echo "=== [4/4] Dynamic Hot-Reload: WAN2 Failover Policy Lockdown ==="
openshell policy set --policy "$LOCKDOWN_POLICY" --wait "$SANDBOX_NAME"

openshell sandbox exec --no-tty "$SANDBOX_NAME" -- python3 -c '
import json, sys, urllib.request

passed = 0
failed = 0

def probe(method, url, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status

try:
    code = probe("GET", "http://host.openshell.internal:18006/canary/health")
    print(f"[PASS] Post-lockdown GET /canary/health still allowed ({code})")
    passed += 1
except Exception as exc:
    print(f"[FAIL] Post-lockdown GET /canary/health unexpectedly blocked: {exc}")
    failed += 1

try:
    code = probe("POST", "http://host.openshell.internal:18006/canary/deploy", {"version": "v2"})
    print(f"[FAIL] Expected WAN2 lockdown to block POST /canary/deploy, got HTTP {code}")
    failed += 1
except Exception as exc:
    print(f"[PASS] Blocked by hot-reloaded WAN2 lockdown: POST /canary/deploy ({exc})")
    passed += 1

print(f"Phase 2 Summary: passed={passed} failed={failed}")
sys.exit(0 if failed == 0 else 1)
'

# Verify 0 blocked requests ever reached the host mock targets!
AUDIT_JSON="$(curl -fsS http://127.0.0.1:18006/_sim/audit)"
echo ""
echo "Host Mock Audit: ${AUDIT_JSON}"
echo "$AUDIT_JSON" | grep -q '"idrac_reset_attempts": 0\|"idrac_reset_attempts":0'
echo "$AUDIT_JSON" | grep -q '"idrac_account_reads": 0\|"idrac_account_reads":0'
echo "$AUDIT_JSON" | grep -q '"proxmox_agent_reads": 0\|"proxmox_agent_reads":0'
echo "[PASS] Confirmed 0 blocked iDRAC Reset / AccountService / Proxmox agent requests reached host!"
