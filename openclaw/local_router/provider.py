"""Loopback chat-completions adapter for the isolated OpenClaw simulator profile."""
import hmac
import json
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .routing import CLARIFY, select

ADDRESS = ("127.0.0.1", 18797)
MODEL = "bge-small-en"
HOLD = "SIMULATION · Unavailable. Hold for valid readings."
ROOT = Path(__file__).resolve().parents[2]


def profile():
    config = json.loads((ROOT / "openclaw/openclaw.simulator.json5").read_text())
    sandbox = config["plugins"]["entries"]["openshell"]["config"]
    sandbox["policy"] = str(ROOT / sandbox["policy"])
    skills = config["skills"]["load"]
    skills["extraDirs"] = [str(ROOT / path) for path in skills["extraDirs"]]
    config["agents"]["defaults"].update(
        model={"primary": f"ccops/{MODEL}"}, thinkingDefault="off", skipBootstrap=True
    )
    config["models"] = {"mode": "replace", "providers": {"ccops": {
        "api": "openai-completions", "baseUrl": f"http://{ADDRESS[0]}:{ADDRESS[1]}/v1",
        "apiKey": "${CCOPS_ROUTER_TOKEN}",
        "models": [{"id": MODEL, "name": "CCOPS local selector", "reasoning": False,
                    "contextWindow": 16384, "maxTokens": 512}],
    }}}
    return config


def render(raw: str) -> str:
    """Accept the simulator response, including OpenClaw's optional warning prefix."""
    if "Simulation stale or clock invalid. Hold for fresh readings." in raw:
        return "SIMULATION · Stale or invalid reading. Hold for fresh readings."
    try:
        data = json.loads(raw[raw.index("{"):])
        if not isinstance(data, dict):
            return HOLD
        if set(data) == {"embeds", "allowed_mentions"} and data["allowed_mentions"] == {"parse": []}:
            card, = data["embeds"]
            if card["title"].startswith("ClawCenterOPS · SIMULATION"):
                return "SIMULATION · Unsent review card\n" + card["description"]
        elif (set(data) <= {"title", "lines", "groups"} and isinstance(data["lines"], list)
              and data["title"].startswith("SIMULATION · ")):
            return "\n".join([data["title"], *data["lines"]])
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        pass
    return HOLD


def reply(request, rank):
    message = request["messages"][-1]
    content = message["content"]
    if isinstance(content, list):
        content = " ".join(part["text"] for part in content if part["type"] == "text")
    if message["role"] == "tool":
        return {"content": render(content)}
    if message["role"] != "user":
        raise ValueError("Expected a user or tool message")
    # OpenClaw wraps the operator's text with optional clock information.
    text = re.sub(r"(?im)^Current time:.*$", "", content).strip()
    text = re.sub(r"^\[[A-Za-z]{3} \d{4}-\d\d-\d\d \d\d:\d\d [A-Z]{2,6}\]\s*", "", text)
    query = select(text, rank)
    if not query or not any(t.get("function", {}).get("name") == "exec" for t in request.get("tools", [])):
        return {"content": CLARIFY}
    command = f"/usr/local/bin/clawops sandbox-query '{query}'"
    return {"tool_calls": [{
        "id": "call_" + secrets.token_hex(8), "type": "function",
        "function": {"name": "exec", "arguments": json.dumps({"command": command, "yieldMs": 30000})},
    }]}


def handler(rank, token):
    model_lock = threading.Lock()  # One embedding call at a time; connections are handled concurrently.

    class Handler(BaseHTTPRequestHandler):
        timeout = 10  # Idle or slow connections are dropped quickly and never block other clients.

        def log_message(self, *args):
            pass  # No prompt, response or credential logging.

        def do_POST(self):
            auth = self.headers.get("Authorization", "").encode()
            if not hmac.compare_digest(auth, f"Bearer {token}".encode()):
                return self.send_error(401)
            if self.path != "/v1/chat/completions":
                return self.send_error(404)
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 1_500_000:
                    return self.send_error(413)
                request = json.loads(self.rfile.read(size))
                if request["model"] != MODEL:
                    return self.send_error(400)
                with model_lock:
                    answer = {"role": "assistant", **reply(request, rank)}
            except (KeyError, IndexError, TypeError, ValueError, AttributeError, RecursionError):
                return self.send_error(400)
            meta = {"id": "chatcmpl-" + secrets.token_hex(8), "created": int(time.time()), "model": MODEL}
            reason = "tool_calls" if "tool_calls" in answer else "stop"
            self.send_response(200)
            if not request.get("stream"):
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                choice = {"index": 0, "message": answer, "finish_reason": reason}
                self.wfile.write(json.dumps(dict(meta, object="chat.completion", choices=[choice])).encode())
                return
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            if "tool_calls" in answer:
                answer["tool_calls"][0]["index"] = 0
            for delta, finish in [(answer, None), ({}, reason)]:
                choice = {"index": 0, "delta": delta, "finish_reason": finish}
                chunk = dict(meta, object="chat.completion.chunk", choices=[choice])
                self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
            self.wfile.write(b"data: [DONE]\n\n")

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True  # A stuck connection must not keep the process alive on shutdown.


def serve(rank, token):
    if len(token) < 32:
        raise ValueError("Set CCOPS_ROUTER_TOKEN to a fresh random secret of at least 32 characters.")
    with Server(ADDRESS, handler(rank, token)) as server:
        print(f"CCOPS local selector listening on {ADDRESS[0]}:{ADDRESS[1]}", flush=True)
        server.serve_forever()
