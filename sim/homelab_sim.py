"""Fault-injecting homelab simulator (stub). Owner: audit/test lead.

Serves fake read-only endpoints on localhost so tests never need real hardware:
  GET /api/v1/node   Headscale node list      (scenario: healthy | node_offline | key_expired)
  GET /v1/health     clawops-node health      (scenario: healthy | degraded | down)

Usage in a test:
  with HomelabSim(headscale="node_offline") as sim:
      url = sim.url   # http://127.0.0.1:<port>
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HEADSCALE = {
    "healthy": [{"name": "vps-test", "online": True, "expiry": "2099-01-01T00:00:00Z"}],
    "node_offline": [{"name": "vps-test", "online": False, "expiry": "2099-01-01T00:00:00Z"}],
    "key_expired": [{"name": "vps-test", "online": True, "expiry": "2000-01-01T00:00:00Z"}],
}
NODE_HEALTH = {
    "healthy": (200, {"status": "ok"}),
    "degraded": (200, {"status": "degraded", "reason": "disk 95%"}),
    "down": (503, {"status": "down"}),
}


class HomelabSim:
    def __init__(self, headscale="healthy", node="healthy"):
        sim = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/api/v1/node":
                    code, body = 200, {"nodes": HEADSCALE[sim.headscale]}
                elif self.path == "/v1/health":
                    code, body = NODE_HEALTH[sim.node]
                else:
                    code, body = 404, {"error": "not found"}
                self._send(code, body)

            def do_POST(self):  # the sim is read-only: any mutation is refused
                self._send(403, {"error": "read-only"})

            do_PUT = do_PATCH = do_DELETE = do_POST

            def _send(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.headscale, self.node = headscale, node
        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._srv.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self._srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self._srv.server_close()
