"""The live software must never contain or fall back to simulated data.

Demo and simulation code lives in `clawops/demo/` and `sim/`. These tests keep it that way.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from click.testing import CliRunner

import clawops
from clawops import discovery
from clawops.cli import main as cli_main
from clawops.config import ClawOpsConfig, ConfigMissingError, load_config

PKG = Path(clawops.__file__).parent
FORBIDDEN = ("clawops.demo", "sim")
# Only these entry points may import demo code, and only inside a function that runs for an explicit demo flag.
LAZY_OK = {"cli.py", "gui/__init__.py", "gui/setup_routes.py"}


def _imports(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                yield node, a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield node, node.module
            for a in node.names:
                yield node, f"{node.module}.{a.name}"


def _is_forbidden(name: str) -> bool:
    return any(name == f or name.startswith(f + ".") for f in FORBIDDEN)


def _module_level_nodes(tree: ast.Module):
    """Statements that execute at import time (skips function bodies and `if TYPE_CHECKING:` blocks)."""
    stack = list(tree.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.dump(node.test):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def test_live_modules_never_import_demo_code_at_import_time():
    offenders = []
    for path in PKG.rglob("*.py"):
        rel = path.relative_to(PKG).as_posix()
        if rel.startswith("demo/"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for top in _module_level_nodes(tree):
            for node, name in _imports(top):
                if node is top and _is_forbidden(name):
                    offenders.append(f"{rel}:{node.lineno} imports {name}")
    assert not offenders, offenders


def test_only_demo_entry_points_import_demo_code_at_all():
    offenders = []
    for path in PKG.rglob("*.py"):
        rel = path.relative_to(PKG).as_posix()
        if rel.startswith("demo/") or rel in LAZY_OK:
            continue
        for node, name in _imports(ast.parse(path.read_text(encoding="utf-8"))):
            if _is_forbidden(name):
                offenders.append(f"{rel}:{node.lineno} imports {name}")
    assert not offenders, offenders


def test_no_config_means_an_error_not_a_made_up_fleet(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CLAWOPS_CONFIG", raising=False)
    with pytest.raises(ConfigMissingError, match="clawops setup"):
        load_config(None)
    for cmd in (["status", "--no-poll"], ["collect", "--once"], ["tui", "--once"], ["gui", "--no-open"], ["doctor"]):
        r = CliRunner().invoke(cli_main, cmd)
        assert r.exit_code != 0 and "clawops setup" in r.output, cmd


def test_local_config_is_picked_up_by_default(tmp_path, monkeypatch):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "clawops.local.yaml").write_text("poll_interval_seconds: 33\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CLAWOPS_CONFIG", raising=False)
    assert load_config(None).poll_interval_seconds == 33


def test_obsolete_modes_load_as_live_and_nothing_else_is_accepted(caplog):
    assert ClawOpsConfig.model_validate({"mode": "hybrid"}).mode == "live"
    assert ClawOpsConfig.model_validate({"mode": "mock"}).mode == "live"
    with pytest.raises(ValueError):
        ClawOpsConfig.model_validate({"mode": "simulated"})
    assert not hasattr(__import__("clawops.config", fromlist=["x"]), "default_mock_config")


def test_live_gui_has_no_demo_routes_or_demo_scanner(tmp_path):
    from fastapi.testclient import TestClient

    from clawops.gui import create_app
    from clawops.store import StateStore
    config = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    app = create_app(config, StateStore(tmp_path), poll=False, token="t" * 32)
    assert app.state.gui.demo is None
    from clawops.gui.setup_routes import SetupState  # noqa: F401
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        h = {"X-ClawOps-Token": "t" * 32, "Content-Type": "application/json"}
        assert c.post("/api/demo/scenario", json={"scenario": "outage"}, headers=h).status_code == 404
        info = c.get("/api/system", headers=h).json()
        assert info["mode"] == "live" and info["scenarios"] == []
        assert c.get("/api/setup", headers=h).json()["demo"] is False
    assert [r for r in app.routes if getattr(r, "path", "") == "/api/setup/scan"]


def test_live_setup_uses_the_real_scanner(tmp_path):
    from clawops.gui import create_app
    from clawops.store import StateStore
    config = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path})
    live = create_app(config, StateStore(tmp_path), poll=False, token="t" * 32)
    # the route table is built by register(); reach the state through a closure-free check
    from clawops.gui import setup_routes
    st = setup_routes.register(live, config, demo=False)
    assert st.scanner is discovery.scan and st.demo is False


def test_collector_snapshots_contain_no_demo_sources(tmp_path):
    from clawops.collector import CollectorEngine
    from clawops.config import GenericProbeConfig, GenericTargetConfig
    from clawops.store import StateStore
    cfg = ClawOpsConfig(workstation={"enabled": False}, storage={"data_dir": tmp_path},
                        generic_targets=[GenericTargetConfig(name="x", host="127.0.0.1",
                                                             probes=[GenericProbeConfig(kind="tcp", port=9, timeout_s=0.3)])])
    store = StateStore(tmp_path)
    CollectorEngine(cfg, store).poll_once(enable_llm_triage=False)
    assert {r["source"] for r in store.latest_snapshots()} == {"generic"}
