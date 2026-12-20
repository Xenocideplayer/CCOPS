"""clawops-probe: a tiny, read-only agent for machines that cannot run `clawops-node` (Windows, macOS, BSD, anything).

The probe answers one question, "how is this machine?", over the same `/v1/health` address, bearer token and
environment variables as `clawops-node`, so `remote_nodes:` entries and discovery work for both without change.

Design rules (see docs/PROBE.md):
* standard library only, so it runs from a plain Python install on any OS (copy `clawops/probe` and `clawops/osinfo`);
* read-only: GET only; every other method is refused; no endpoint takes an argument, runs a command or changes state;
* nothing runs between requests: no polling loop, no standing background work (each connection has a short-lived
  deadline timer);
* one reading is shared for a few seconds, so many callers cost one collection;
* same fail-closed token and bind rules as `clawops-node`.
"""
