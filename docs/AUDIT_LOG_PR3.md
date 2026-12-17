# Review of PR 3 (feat/p1-local-hardware-ready, commit 5fa9077)

Kept in its own file so it cannot conflict with the Audit 1-6 rows in `docs/AUDIT_LOG.md` (PR 4); fold it in when both land.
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
