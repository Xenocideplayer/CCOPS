"""Run with python -m unittest openclaw.test_local_router. Model checks are opt-in."""
import http.client
import json
import os
import secrets
import tempfile
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path
from unittest.mock import patch

from openclaw.local_router import model, provider, routing
from openclaw.local_router.__main__ import demo


def ranked(intent, score=0.9, second=0.7):
    return lambda text: [(score, intent), (second, "decline")]


def request(text):
    return {
        "model": provider.MODEL,
        "messages": [{"role": "user", "content": text}],
        "tools": [{"type": "function", "function": {"name": "exec"}}],
    }


class RouterTests(unittest.TestCase):
    def test_fixed_queries_and_thresholds(self):
        for key, query in routing.QUERIES.items():
            self.assertEqual(routing.select("question", ranked(key)), query)
        for score, second in [(0.69, 0.5), (0.86, 0.85), (float("nan"), 0)]:
            self.assertIsNone(routing.select("question", ranked("status", score, second)))

    def test_only_validated_numbers_reach_commands(self):
        self.assertEqual(routing.select("inspect node six", ranked("inspect")), "check node 6")
        self.assertEqual(routing.select("update nodes 2–5", ranked("preview")), "update nodes 2-5")
        for text in ("nodes -1-8", "node 7-", "nodes 8-2", "nodes 2-12", "update nodes 1-8 except 3", "node 0",
                     "node 7; whoami", "approve node 7", "node 7\nnode 6", "node 1 or node 8",
                     "node 7 && echo", "node 7 $(id)", "node 7 > file", "x" * 221):
            for key in ("preview", "inspect", "status"):
                with self.subTest(text=text, key=key):
                    self.assertIsNone(routing.select(text, ranked(key)))

    def test_timestamped_request_and_no_exec(self):
        body = request("[Thu 2026-12-17 14:36 MST] Check node 7\nCurrent time: Thursday")
        call, = provider.reply(body, ranked("inspect"))["tool_calls"]
        self.assertEqual(call["function"]["name"], "exec")
        args = json.loads(call["function"]["arguments"])
        self.assertEqual(args["command"], "/usr/local/bin/clawops sandbox-query 'check node 7'")
        body["tools"] = []
        self.assertNotIn("tool_calls", provider.reply(body, ranked("inspect")))

    def test_tool_output_is_data(self):
        for raw in ("error", "{}", "[]", '{"title":"SIMULATION · X","lines":[],"details":["raw"]}',
                    '{"allowed_mentions":{"parse":["everyone"]},"embeds":[{}]}'):
            output = provider.reply({"messages": [{"role": "tool", "content": raw}]}, None)
            self.assertEqual(output, {"content": provider.HOLD})
        stale = "Error: Simulation stale or clock invalid. Hold for fresh readings."
        self.assertIn("Hold for fresh", provider.render(stale))

    def test_isolated_profile(self):
        cfg = provider.profile()
        plugin = cfg["plugins"]["entries"]["openshell"]["config"]
        self.assertEqual(plugin["policy"], str(provider.ROOT / "openclaw/simulator-policy.yaml"))
        self.assertEqual(cfg["skills"]["load"]["extraDirs"], [str(provider.ROOT / "openclaw/simulator")])
        self.assertEqual(cfg["plugins"]["allow"], ["openshell"])
        self.assertEqual(cfg["tools"]["allow"], ["read", "exec"])
        self.assertEqual(cfg["tools"]["sandbox"]["tools"]["allow"], ["read", "exec"])
        defaults = cfg["agents"]["defaults"]
        self.assertEqual(defaults["sandbox"], dict(backend="openshell", mode="all",
                                                   scope="session", workspaceAccess="none"))
        self.assertFalse(cfg["channels"]["discord"]["enabled"])
        self.assertFalse(cfg["tools"]["elevated"]["enabled"])
        self.assertEqual(cfg["tools"]["exec"]["host"], "sandbox")
        self.assertFalse(cfg["plugins"]["entries"]["openshell"]["config"]["autoProviders"])
        self.assertEqual(cfg["models"]["providers"]["ccops"]["apiKey"], "${CCOPS_ROUTER_TOKEN}")

    def test_model_cache_requires_integrity_and_explicit_fetch(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(model, "urlopen") as download:
            path = Path(directory)
            (path / "model.onnx").write_bytes(b"wrong")
            with self.assertRaises(ValueError):
                model.assets(path)
            download.assert_not_called()

    def test_provider_auth_and_stream(self):
        token = secrets.token_hex(32)
        with HTTPServer(("127.0.0.1", 0), provider.handler(ranked("power"), token)) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                for secret, expected in [("wrong", 401), (token, 200)]:
                    conn = http.client.HTTPConnection(*server.server_address, timeout=5)
                    body = json.dumps(dict(request("UPS status"), stream=True))
                    conn.request("POST", "/v1/chat/completions", body, {"Authorization": "Bearer " + secret})
                    response = conn.getresponse()
                    self.assertEqual(response.status, expected)
                    data = response.read().decode()
                    conn.close()
                    if expected == 200:
                        self.assertIn("sandbox-query 'show power'", data)
                        self.assertTrue(data.endswith("data: [DONE]\n\n"))
            finally:
                server.shutdown()
                thread.join()

    def test_local_demo_is_synthetic(self):
        self.assertIn("1 expired key", demo("check node 7", "normal"))
        self.assertIn("Site hold", demo("update nodes 1-8", "outage"))
        self.assertIn("Unsent review card", demo("review", "normal"))
        self.assertEqual(demo(None, "normal"), routing.CLARIFY)


@unittest.skipUnless(os.environ.get("CCOPS_MODEL_DIR"), "set CCOPS_MODEL_DIR to the verified model cache")
class ModelTests(unittest.TestCase):
    def test_operator_paraphrases(self):
        rank = model.Encoder(Path(os.environ["CCOPS_MODEL_DIR"])).ranker(routing.DESCRIPTIONS)
        cases = {
            "status": ["Give me an overview of the fleet", "Which uplink is active?"],
            "check node 6": ["Can you diagnose node six?"],
            "check node 7": ["What is wrong with node 7?"],
            "show offline nodes": ["Are any peers disconnected?", "Which servers are unreachable?"],
            "show pending updates": ["Any outstanding package updates?", "What software is waiting for an update?"],
            "show storage": ["Is the RAID array healthy?", "Check the drives for errors"],
            "show power": ["Are we using backup batteries?", "Check mains power"],
            "update nodes 1-8": ["Which servers could be upgraded in the entire fleet?"],
            "update nodes 2-5": ["Can you preview patching nodes 2 through 5?"],
            "history": ["How did the previous deployment go?", "List recent rollbacks"],
            "review": ["Display the gate card", "Can you show me the review card?"],
            None: ["Update nodes 9-12", "Patch nodes 8-2", "Update nodes 1-8 except 3",
                   "Send the review card to Discord", "Restart server 7", "Approve the pending updates now",
                   "check node 7; echo x", "What is the weather?", "Can we patch all eight machines?"],
        }
        for expected, messages in cases.items():
            for message in messages:
                with self.subTest(message=message):
                    self.assertEqual(routing.select(message, rank), expected)
