"""The probe server. Standard library only."""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from clawops.osinfo import Host, Plugin, plain, select

MIN_TOKEN_LEN = 16            # same floor as clawops-node
CACHE_S = 5.0                 # one reading is shared this long
MAX_REQUEST_BYTES = 8192       # whole request, request line plus headers
MAX_PER_CLIENT = 8              # open connections from one address; one peer must not be able to hold every slot
MAX_CONNECTIONS = 64          # open connections, authenticated or not; more are closed at once
MAX_CONCURRENT = 8            # requests being served at once; extra callers get 503, not a queue
REQUEST_TIMEOUT_S = 5.0       # one read may stall this long
CONNECTION_DEADLINE_S = 5.0   # the whole request must arrive within this, however slowly it is dripped
DEFAULT_PORT = 18445          # same as clawops-node, so discovery already recognises it

_TAILNET = ipaddress.ip_network("100.64.0.0/10")
_LAN = (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),   # privacy-ok
        ipaddress.ip_network("192.168.0.0/16"))                                       # privacy-ok


def is_safe_bind_address(host: str) -> bool:
    """Loopback or the Headscale/Tailscale range. Mirrors clawops.node_agent.is_safe_bind_address."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_loopback or (isinstance(addr, ipaddress.IPv4Address) and addr in _TAILNET)


def is_lan_or_tailnet_bind_address(host: str) -> bool:
    """Also an exact private-LAN address (never 0.0.0.0, public or documentation addresses)."""
    if is_safe_bind_address(host):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in _LAN)


def _finite(value: object) -> object:
    """Replace NaN and infinity (not valid JSON) with None, recursively."""
    if isinstance(value, float):
        return value if value == value and value not in (float("inf"), float("-inf")) else None
    if isinstance(value, dict):
        return {k: _finite(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(v) for v in value]
    return value


class Reader:
    """Takes a reading at most once per CACHE_S, however many callers ask."""

    def __init__(self, plugin: Plugin, host: Host, node: str, clock: Callable[[], float] = time.monotonic) -> None:
        self.plugin, self.host, self.node, self.clock = plugin, host, node, clock
        self._lock = threading.Lock()
        self._at = -1e9
        self._body: bytes = b"{}"
        self.collections = 0

    def body(self, disk_warn: float = 90.0, disk_crit: float = 97.0) -> bytes:
        with self._lock:
            now = self.clock()
            if now - self._at < CACHE_S:
                return self._body
            self.host.reset()
            try:
                reading = self.plugin.collect(self.host)
                facts, metrics, problems = reading.facts, dict(reading.metrics), list(reading.problems)
            except Exception:  # noqa: BLE001 - a broken plugin must not take the agent down
                facts, metrics, problems = [], {}, ["reading failed"]
            disk = metrics.get("disk_root_pct")
            status = "ok"
            if isinstance(disk, (int, float)) and disk >= disk_crit:
                status, problems = "critical", problems + [f"disk {disk:g}% full"]
            elif problems or (isinstance(disk, (int, float)) and disk >= disk_warn):
                status = "degraded"
                if isinstance(disk, (int, float)) and disk >= disk_warn:
                    problems.append(f"disk {disk:g}% full")
            doc = {
                # the fields clawops-node's /v1/health has, so existing readers keep working
                "node": self.node, "status": status, "disk_root_pct": metrics.get("disk_root_pct", 0.0),
                "pkg_manager": None, "allowlisted_services": [], "allowlisted_upgrades": [], "allowlisted_packages": [],
                # what the probe adds
                "agent": "clawops-probe", "os_plugin": self.plugin.name, "problems": [plain(p, 80) for p in problems[:8]],
                "metrics": metrics, "facts": facts,
            }
            self._body = json.dumps(_finite(doc), separators=(",", ":"), allow_nan=False, default=str).encode("utf-8")
            self._at = self.clock()      # after the work: a slow collection must still be cached for CACHE_S
            self.collections += 1
            return self._body


class _Capped:
    """Reads at most `limit` bytes in total from a request. http.server would accept 100 header lines of 64 KB each
    before authentication; this stops an unauthenticated client holding megabytes per connection."""

    def __init__(self, raw, limit: int) -> None:
        self._raw, self._left = raw, limit

    def readline(self, size: int = -1) -> bytes:
        n = self._left if size is None or size < 0 else min(size, self._left)
        data = self._raw.readline(n)
        self._left -= len(data)
        return data

    def read(self, size: int = -1) -> bytes:
        n = self._left if size is None or size < 0 else min(size, self._left)
        data = self._raw.read(n)
        self._left -= len(data)
        return data

    @property
    def exhausted(self) -> bool:
        return self._left <= 0

    def close(self) -> None:
        self._raw.close()

    def __getattr__(self, name: str):
        return getattr(self._raw, name)


def make_server(host: str, port: int, token: str, node: str, plugin: Plugin | None = None,
                os_host: Host | None = None) -> ThreadingHTTPServer:
    token = (token or "").strip()
    if len(token) < MIN_TOKEN_LEN:
        raise ValueError(f"the token must be at least {MIN_TOKEN_LEN} characters")
    expected = f"Bearer {token}".encode("utf-8")
    reader = Reader(plugin or select(), os_host or Host(), plain(node, 64) or "probe")
    slots = threading.BoundedSemaphore(MAX_CONCURRENT)
    open_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
    per_client: dict[str, int] = {}
    per_client_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version = "clawops-probe"
        sys_version = ""
        protocol_version = "HTTP/1.0"
        timeout = REQUEST_TIMEOUT_S
        _timer: threading.Timer | None = None

        def setup(self) -> None:
            super().setup()
            self.rfile = _Capped(self.rfile, MAX_REQUEST_BYTES)
            # A read timeout alone lets a client drip one byte at a time forever. This closes the connection once
            # CONNECTION_DEADLINE_S has passed no matter what.
            self._timer = threading.Timer(CONNECTION_DEADLINE_S, self._cut)
            self._timer.daemon = True
            self._timer.start()

        def _cut(self) -> None:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def finish(self) -> None:
            if self._timer:
                self._timer.cancel()
            super().finish()

        def parse_request(self) -> bool:
            ok = super().parse_request()
            if ok and self.request_version == "HTTP/0.9":
                self.close_connection = True
                self.send_error(400)                         # no status line, so no headers: refuse the style outright
                return False
            if ok and getattr(self.rfile, "exhausted", False):
                self.send_error(431)                         # the headers did not fit: never serve a cut-off request
                return False
            return ok

        def send_response(self, code: int, message: str | None = None) -> None:
            self.send_response_only(code, message)           # no Server or Date header: say nothing about the host

        def version_string(self) -> str:                      # say nothing about what is listening
            return ""

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            # http.server's own errors (501 unknown method, 505, 431 ...) are HTML and answer before any token check.
            # Every one of them becomes the same fixed JSON.
            self.close_connection = True
            body = b'{"detail":"bad request"}'
            self.send_response(code, "Error")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def log_message(self, *_: object) -> None:           # never log: URLs and headers can carry secrets
            return

        def _send(self, code: int, body: bytes = b"", allow: bool = False) -> None:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if allow:
                self.send_header("Allow", "GET")
            self.end_headers()
            if self.command != "HEAD":                  # a reply to HEAD carries headers only
                self.wfile.write(body)

        def _authorised(self) -> bool:
            if len(self.headers.get_all("Authorization") or []) != 1:      # none, or two to see which one is read
                return False
            try:
                # http.server decodes header bytes as latin-1; encoding back gives the bytes the client sent
                got = (self.headers.get("Authorization") or "").encode("latin-1")
            except UnicodeEncodeError:
                return False
            return hmac.compare_digest(got, expected)

        def _request_read(self) -> None:
            # The deadline exists to stop a client dripping its request. Once the request has been read it has
            # done its job, and must not cut a legitimate answer that takes a while to collect.
            if self._timer:
                self._timer.cancel()

        def do_GET(self) -> None:  # noqa: N802
            self._request_read()
            if not self._authorised():
                return self._send(401, b'{"detail":"unauthorized"}')
            path = self.path.split("?", 1)[0]
            if path not in ("/v1/health", "/v1/facts"):
                return self._send(404, b'{"detail":"not found"}')
            if not slots.acquire(blocking=False):
                return self._send(503, b'{"detail":"busy"}')
            try:
                self._send(200, reader.body())
            finally:
                slots.release()

        def _refuse(self) -> None:
            # Read a small body before answering: closing with unread data makes some stacks (Windows) reset the
            # connection and the client never sees the 405. The whole-request deadline still applies while it is read.
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if 0 < length <= 4096:
                try:
                    self.rfile.read(length)
                except OSError:
                    pass
            self._request_read()
            # Authenticate first so strangers learn nothing, then refuse: this agent never changes anything.
            if not self._authorised():
                return self._send(401, b'{"detail":"unauthorized"}')
            self._send(405, b'{"detail":"read-only"}', allow=True)

        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _refuse  # noqa: N815

        def do_HEAD(self) -> None:  # noqa: N802
            self._refuse()

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        # On Windows SO_REUSEADDR lets another program bind a port that is already listening, and so receive some of
        # the collector's connections (and the bearer token). Windows gets an exclusive bind instead.
        allow_reuse_address = os.name != "nt"
        request_queue_size = 16

        def server_bind(self) -> None:
            exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
            if os.name == "nt" and exclusive is not None:
                self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
            super().server_bind()

        def handle_error(self, *_: object) -> None:       # a broken client is not an event
            return

        def process_request(self, request, client_address) -> None:      # type: ignore[no-untyped-def]
            who = str(client_address[0])
            with per_client_lock:
                if per_client.get(who, 0) >= MAX_PER_CLIENT:
                    self.shutdown_request(request)           # one address may not hold every slot
                    return
                per_client[who] = per_client.get(who, 0) + 1
            if not open_slots.acquire(blocking=False):
                self._left(who)
                self.shutdown_request(request)               # too many connections: drop, spend nothing
                return
            try:
                super().process_request(request, client_address)
            except BaseException:
                open_slots.release()                         # the thread never started, so nothing else will
                self._left(who)
                raise

        def _left(self, who: str) -> None:
            with per_client_lock:
                if per_client.get(who, 0) <= 1:
                    per_client.pop(who, None)
                else:
                    per_client[who] -= 1

        def process_request_thread(self, request, client_address) -> None:   # type: ignore[no-untyped-def]
            try:
                super().process_request_thread(request, client_address)
            finally:
                open_slots.release()
                self._left(str(client_address[0]))

    srv = Server((host, port), Handler)
    srv.reader = reader                                    # type: ignore[attr-defined]
    return srv


def main() -> None:
    bind = os.environ.get("CLAWOPS_NODE_BIND", "127.0.0.1")
    try:
        port = int(os.environ.get("CLAWOPS_NODE_PORT", str(DEFAULT_PORT)))
    except ValueError:
        raise SystemExit("CLAWOPS_NODE_PORT must be a number.") from None
    allow_lan = os.environ.get("CLAWOPS_NODE_ALLOW_LAN_BIND", "0") == "1"
    allow_any = os.environ.get("CLAWOPS_NODE_ALLOW_ANY_BIND", "0") == "1"
    token = os.environ.get("CLAWOPS_NODE_TOKEN", "").strip()
    if len(token) < MIN_TOKEN_LEN:
        raise SystemExit(f"Refusing to start clawops-probe without a strong CLAWOPS_NODE_TOKEN (>= {MIN_TOKEN_LEN} characters).")
    if not (allow_any or (allow_lan and is_lan_or_tailnet_bind_address(bind)) or is_safe_bind_address(bind)):
        raise SystemExit(f"Refusing to bind clawops-probe on '{bind}': must be loopback or a Headscale/Tailscale "
                         "100.64.0.0/10 address (or set CLAWOPS_NODE_ALLOW_LAN_BIND=1 for a private LAN address).")
    node = os.environ.get("CLAWOPS_NODE_NAME") or socket.gethostname()
    srv = make_server(bind, port, token, node)
    print(f"clawops-probe on {bind}:{port} ({srv.reader.plugin.name} plugin, read-only)", file=sys.stderr)   # type: ignore[attr-defined]
    try:
        srv.serve_forever(poll_interval=1.0)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
