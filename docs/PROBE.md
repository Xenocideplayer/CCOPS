# clawops-probe: watch Windows, macOS, BSD and other machines

`clawops-node` is for Linux servers. **`clawops-probe` is the same idea for everything else**: a tiny read-only agent that reports how a machine is, so a Windows server, a Mac mini or a FreeBSD box shows up in ClawOps with real facts (OS, uptime, memory, disk, battery, restart needed) instead of just "reachable".

It uses the same address (`/v1/health`), port (18445), bearer token and environment variables as `clawops-node`. So `remote_nodes:` entries, `clawops setup` and `clawops doctor` work for both, and the dashboard shows the same System details card.

## What it will and will not do

- **Read only.** It answers `GET /v1/health` (and `/v1/facts`, the same data). Every other method is refused. It has no way to restart, install, upgrade or run anything. For Linux maintenance actions use `clawops-node`.
- **Standard library only.** No packages to install. Copy the `clawops/__init__.py`, `clawops/osinfo/` and `clawops/probe/` folders to the machine and run `python -m clawops.probe` (or `clawops-probe` if you installed the whole package).
- **Almost no cost.** It does nothing until asked: no background thread, no timer. One reading is shared for 5 seconds however many callers ask (a request is about a millisecond when cached). At most 64 open connections and 8 served at once; extras are dropped.
- **Fail closed, like `clawops-node`.** It refuses to start without a token of at least 16 characters, and refuses to bind to anything but loopback or a Headscale/Tailscale address unless you opt in to a private LAN address. Its bind rules are tested against `clawops-node`'s to stay identical. It never logs.

## Set it up

On the machine to watch (a recent Python 3; the tests run on 3.11):

```powershell
$env:CLAWOPS_NODE_TOKEN = "<a long random secret>"
$env:CLAWOPS_NODE_BIND  = "100.64.0.20"      # its Tailscale/Headscale address (or 127.0.0.1 to test)
$env:CLAWOPS_NODE_NAME  = "windows-server"
python -m clawops.probe
```

On the monitoring machine, set the same secret in an environment variable and add the machine (or let `clawops setup` find it on port 18445):

```yaml
remote_nodes:
  - name: windows-server
    url: http://100.64.0.20:18445
    token_env: WINDOWS_SERVER_TOKEN
```

For a private LAN instead of a tailnet, also set `CLAWOPS_NODE_ALLOW_LAN_BIND=1` and bind to that machine's exact LAN address. Traffic is plain HTTP, so prefer a tailnet or an encrypted network.

### Keep it running

Write these in your own notes with your own paths. They are examples, not shipped files.

- **Windows:** Task Scheduler, "At startup", run `python.exe -m clawops.probe` as a low-privilege account. It needs no administrator rights.
- **macOS:** a launchd agent with `RunAtLoad` and `KeepAlive`, running `python3 -m clawops.probe`.
- **FreeBSD/OpenBSD/NetBSD:** an `rc.d` script or `daemon -r python3 -m clawops.probe`.

## What the collector does with the reply

The reply is treated as untrusted: body capped at 128 KB, no redirects followed, only known metric names with sane numbers kept, facts re-validated, text cleaned. A machine that is unreachable is `critical`, a rejected token is `unknown`, a malformed reply is `unknown`. Reading a plain `clawops-node` works too (disk and status), so Linux nodes in `remote_nodes` now show on the dashboard as well.

## Honest limits

- Plain HTTP with a bearer token: use it on a tailnet or trusted network, not the open internet.
- macOS and BSD plugins have not run on real machines yet (see OS_PLUGINS.md). The Windows and Linux ones are exercised by the tests.
- The probe reports on the machine it runs on, nothing else. It cannot see other hosts.
