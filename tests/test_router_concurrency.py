"""Concurrency limits of the local router provider (follow-up hardening for audit 13 / D1)."""
import http.client
import json
import socket
import threading
import time

from openclaw.local_router import provider

TOKEN = "t" * 40
BODY = {"model": provider.MODEL, "messages": [{"role": "user", "content": "how is the fleet"}], "tools": []}


def _start(monkeypatch, rank=None):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    monkeypatch.setattr(provider, "ADDRESS", ("127.0.0.1", port))
    rank = rank or (lambda text: [(0.95, "status"), (0.2, "decline")])
    threading.Thread(target=provider.serve, args=(rank, TOKEN), daemon=True).start()
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return port
        except OSError:
            time.sleep(0.05)
    raise AssertionError("provider did not start")


def _ask(port, timeout=3):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    conn.request("POST", "/v1/chat/completions", json.dumps(BODY),
                 {"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    return conn.getresponse().status


def test_idle_and_half_sent_connections_do_not_block_valid_requests(monkeypatch):
    port = _start(monkeypatch)
    held = [socket.create_connection(("127.0.0.1", port)) for _ in range(3)]
    held[1].sendall(b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\n")
    try:
        assert _ask(port) == 200
    finally:
        for s in held:
            s.close()


def test_connections_beyond_the_cap_are_closed_and_slots_are_freed(monkeypatch):
    monkeypatch.setattr(provider, "MAX_CONNECTIONS", 4)
    port = _start(monkeypatch)
    held = [socket.create_connection(("127.0.0.1", port)) for _ in range(4)]
    time.sleep(0.3)
    extra = socket.create_connection(("127.0.0.1", port))
    extra.settimeout(2)
    try:
        assert extra.recv(1) == b""  # closed by the server, no thread spent on it
    finally:
        extra.close()
    for s in held:
        s.close()
    time.sleep(0.5)
    assert _ask(port) == 200  # slots were released


def test_slow_trickle_is_cut_off_by_the_total_deadline(monkeypatch):
    monkeypatch.setattr(provider, "REQUEST_DEADLINE", 1)
    port = _start(monkeypatch)
    slow = socket.create_connection(("127.0.0.1", port))
    slow.settimeout(4)
    try:
        started = time.monotonic()
        slow.sendall(b"POST /v1/chat/completions HTTP/1.1\r\n")
        time.sleep(0.6)
        slow.sendall(b"Host: x\r\n")
        assert slow.recv(1) == b""  # server shut the connection down at the deadline
        assert time.monotonic() - started < 3.5
    finally:
        slow.close()


def test_hung_model_gives_503_not_an_endless_wait(monkeypatch):
    monkeypatch.setattr(provider, "MODEL_WAIT", 0.5)
    release = threading.Event()

    def rank(text):
        release.wait(5)
        return [(0.95, "status"), (0.2, "decline")]

    port = _start(monkeypatch, rank)
    first = threading.Thread(target=_ask, args=(port, 8), daemon=True)
    first.start()
    time.sleep(0.3)
    try:
        assert _ask(port, 3) == 503
    finally:
        release.set()
        first.join(5)
