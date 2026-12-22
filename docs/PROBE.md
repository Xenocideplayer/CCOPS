# clawops-probe: watch Windows, macOS, BSD and other machines

`clawops-node` is for Linux servers. **`clawops-probe` is the same idea for everything else**: a tiny read-only agent that reports how a machine is, so a Windows server, a Mac mini or a FreeBSD box shows up in ClawOps with real facts (OS, uptime, memory, disk, battery, restart needed) instead of just "reachable".

It uses the same address (`/v1/health`), port (18445), bearer token and environment variables as `clawops-node`. So `remote_nodes:` entries and `clawops setup` work for both, and the dashboard shows the same System details card. `clawops doctor` checks the port and the token variable name for both but cannot tell a probe from a node. Setup also cannot tell them apart: it labels anything on port 18445 "clawops-node or clawops-probe".

## What it will and will not do

- **Read only.** It answers `GET /v1/health` (and `/v1/facts`, the same data); any other path is 404. Every other method is refused (405 once the token checks out, 401 otherwise). It has no way to restart, install, upgrade or run anything. For Linux maintenance actions use `clawops-node`.
- **Standard library only.** No packages to install. Copy `clawops/__init__.py` and the `clawops/osinfo/` and `clawops/probe/` folders to the machine, keeping the `clawops/` folder around them, and run `python -m clawops.probe` (or `clawops-probe` if you installed the whole package).
- **Almost no cost.** It does nothing until asked: nothing runs between requests (no polling loop; each connection has a short-lived deadline timer). Each request must arrive within 5 seconds in total, however slowly it is dripped, so slow clients cannot fill its 64 connection slots. Once a request has arrived, a slow reading (up to the 8 second command budget) is not cut off. One reading is shared for 5 seconds however many callers ask (a request is about a millisecond when cached). At most 64 open connections (8 from any one address, so one machine cannot crowd out the collector); connections beyond that are closed at once. At most 8 requests are served at once; a ninth gets `503 busy` instead of waiting in a queue. Errors from the HTTP library itself are replaced by one fixed JSON answer, and a request with two `Authorization` headers is refused. A whole request, headers included, may not exceed 8 KB, and it is dropped before the token is even checked. On Windows the port is bound exclusively, so no other program can listen on it alongside the probe.
- **Fail closed, like `clawops-node`.** It refuses to start without a token of at least 16 characters, and refuses to bind to anything but loopback or a Headscale/Tailscale address unless you opt in to a private LAN address. Its bind rules are tested against `clawops-node`'s to stay identical. It never logs.

## Set it up

On the machine to watch (a recent Python 3; the tests run on 3.11):

```powershell
$env:CLAWOPS_NODE_TOKEN = "<a long random secret>"
$env:CLAWOPS_NODE_BIND  = "<tailnet-address>"      # its Tailscale/Headscale address (or 127.0.0.1 to test)
$env:CLAWOPS_NODE_NAME  = "windows-server"
python -m clawops.probe
```

On the monitoring machine, set the same secret in an environment variable and add the machine (or let `clawops setup` find it on port 18445):

```yaml
remote_nodes:
  - name: windows-server
    url: http://<tailnet-address>:18445
    token_env: CLAWOPS_WINDOWS_SERVER_TOKEN
```

For a private LAN instead of a tailnet, also set `CLAWOPS_NODE_ALLOW_LAN_BIND=1` and bind to that machine's exact LAN address. Traffic is plain HTTP, so prefer a tailnet or an encrypted network.

### Keep it running

Write these in your own notes with your own paths. They are examples, not shipped files.

- **Windows:** Task Scheduler, "At startup", run `python.exe -m clawops.probe` as a low-privilege account. It needs no administrator rights.
- **macOS:** a launchd agent with `RunAtLoad` and `KeepAlive`, running `python3 -m clawops.probe`.
- **FreeBSD/OpenBSD/NetBSD:** an `rc.d` script or `daemon -r python3 -m clawops.probe`.

## What the collector does with the reply

The reply is treated as untrusted: read in pieces and abandoned past 128 KB (compressed replies are refused, so nothing can expand past the cap), the whole exchange limited to about 9 seconds even if the peer drips its headers (a node that hangs is marked critical "too slow" and is not asked again until the stuck attempt ends, so it can hold at most one thread), no redirects followed, proxy environment variables (`HTTP_PROXY` and friends) ignored so the token can only go to the node itself, only known metric names with sane numbers kept, every fact re-checked by kind before it is stored, text cleaned. Up to 8 `remote_nodes` are asked at the same time, so a few unreachable machines cost one wait, not one each. An error never repeats the address or token. `url` must be `http://` or `https://` with no `user:password@` (that would replace the token with Basic auth), and a node's name must be a plain safe name (letters, digits, `.`, `_`, `-`) that no other target uses. Every enabled target section is checked, so two targets (or one target and the built-in workstation, `os_info`, UPS or storage checks) with the same name, ignoring spaces at the ends, make the configuration fail to load. Text a remote machine sends is secret-redacted before it is stored. The node's own wording about its problems is never put in the summary (which the triage model reads as trusted context): the summary is fixed wording such as "remote node reports degraded (2 problems)", and the node's text travels as logs, which are scrubbed and marked untrusted. A machine that is unreachable is `critical`, a rejected token is `unknown`, a malformed reply is `unknown`. Reading a plain `clawops-node` works too (disk and status), so Linux nodes in `remote_nodes` now show on the dashboard as well.

## Honest limits

- Plain HTTP with a bearer token: use it on a tailnet or trusted network, not the open internet.
- macOS and BSD plugins have not run on real machines yet (see OS_PLUGINS.md). The Windows and Linux ones are exercised by the tests.
- The probe reports on the machine it runs on, nothing else. It cannot see other hosts.
- `clawops/local_policy.py` treats every `remote_nodes` entry as a `clawops-node` and allows its maintenance paths too; a probe serves none of them (404/405), so this is harmless but untidy.
- The bind rules are copies of `clawops-node`'s, kept identical by a test; if one changes, change both.


## Plain http

The token travels in clear text over `http://`. That is fine on loopback and inside a tailnet (which is encrypted), and a risk on an ordinary LAN where someone else can watch the wire. For a LAN, put the node behind an `https://` front end (and set `verify_tls: true` with a certificate the collector trusts), or keep it on the tailnet.
