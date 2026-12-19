"""Audit 13 repro (independent red-team pass on main cb5b262): the local router provider stalls on one idle connection.

Oracle: the real `provider.serve()` on a free loopback port. `serve()` uses a single-threaded
`HTTPServer`; the handler timeout is 30 s, and the request line is read before the bearer token is
checked. One client that connects and sends nothing therefore blocks every other request for up to
30 s, and can repeat that forever, with no credentials. Anything on the host can take the router
(and with it the demo chat path) down.
"""
import http.client
import json
import socket
import threading
import time

from openclaw.local_router import provider

TOKEN = "t" * 40
BODY = {"model": provider.MODEL, "messages": [{"role": "user", "content": "how is the fleet"}], "tools": []}


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start(monkeypatch):
    port = _free_port()
    monkeypatch.setattr(provider, "ADDRESS", ("127.0.0.1", port))
    rank = lambda text: [(0.95, "status"), (0.2, "decline")]
    threading.Thread(target=provider.serve, args=(rank, TOKEN), daemon=True).start()
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return port
        except OSError:
            time.sleep(0.05)
    raise AssertionError("provider did not start")


def _ask(port, timeout):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    conn.request("POST", "/v1/chat/completions", json.dumps(BODY),
                 {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    return conn.getresponse().status


def test_d1_one_idle_unauthenticated_connection_must_not_block_other_clients(monkeypatch):
    port = _start(monkeypatch)
    assert _ask(port, 3) == 200  # control: the server works
    idle = socket.create_connection(("127.0.0.1", port))
    try:
        started = time.monotonic()
        try:
            status = _ask(port, 3)
        except OSError as exc:
            raise AssertionError(f"a valid request stalled behind one idle connection ({time.monotonic() - started:.1f}s): {exc!r}")
        assert status == 200
    finally:
        idle.close()
