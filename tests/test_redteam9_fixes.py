"""Regression tests for the ninth red-team pass (fixes in the operator-owned files)."""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

import pytest
from pydantic import BaseModel

from clawops.approvals import ApprovalError, ApprovalQueue
from clawops.config import ClawOpsConfig, ConfigInvalidError, load_config
from clawops.store import StateStore

sys.path.insert(0, str(Path(__file__).parent))
import audit_lock  # noqa: E402
import privacy_scan  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "clawops" / "gui" / "static"
GITHUB_TOKEN = "ghp_" + "A1b2C3d4" * 4


def _cfg(tmp_path, **extra):
    return ClawOpsConfig.model_validate({"workstation": {"enabled": False}, "storage": {"data_dir": str(tmp_path)}, **extra})


# -- approval card ------------------------------------------------------------------------------------------------------

def test_the_approval_card_does_not_run_the_command_through_the_display_preferences():
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "k === 'raw'" in js
    card = js[js.index("const card = (a) =>"):js.index("function paint()")]
    assert "raw: a.command" in card and "raw: a.target" in card and "raw: `Scope" in card
    assert "text: a.command" not in js and "text: a.target" not in js


def test_the_command_box_keeps_spaces_and_reads_left_to_right():
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    rule = next(l for l in css.splitlines() if l.strip().startswith(".row-item .code"))
    assert "white-space: pre-wrap" in rule and "direction: ltr" in rule and "unicode-bidi: bidi-override" in rule


@pytest.mark.parametrize("command", ["rm -rf /srv/\u05d0/1/\u05d1", "ssh \u0430dmin reboot", "ssh caf\u00e9 reboot"])
def test_text_outside_ascii_is_never_queued(tmp_path, command):
    q = ApprovalQueue(StateStore(tmp_path), _cfg(tmp_path))
    with pytest.raises(ApprovalError):
        q.request(command, "o", "n", "dangerous", "p")


def test_a_stronger_verdict_replaces_a_milder_one_on_a_repeat_request(tmp_path):
    q = ApprovalQueue(StateStore(tmp_path), _cfg(tmp_path))
    first = q.request("reboot", "scope", "node1", "out_of_scope", "stage1", "minor")
    second = q.request("reboot", "scope", "node1", "dangerous", "stage2", "destroys")
    assert second["id"] == first["id"]
    assert second["verdict"] == "dangerous" and second["reason"] == "destroys"
    assert q.get(first["id"])["verdict"] == "dangerous"
    assert q.request("reboot", "scope", "node1", "out_of_scope", "stage1", "minor")["verdict"] == "dangerous"   # never weaker


def test_a_non_ascii_fingerprint_is_a_clean_error(tmp_path):
    q = ApprovalQueue(StateStore(tmp_path), _cfg(tmp_path))
    a = q.request("reboot", "scope", "node1", "dangerous", "s")
    with pytest.raises(ApprovalError):
        q.decide(a["id"], True, "cli", fingerprint_prefix="\u00e9" * 12)


def test_the_gui_rejects_a_fingerprint_that_is_not_hex(tmp_path):
    from fastapi.testclient import TestClient
    from clawops.gui import create_app

    cfg = _cfg(tmp_path)
    store = StateStore(tmp_path)
    q = ApprovalQueue(store, cfg)
    a = q.request("reboot", "scope", "node1", "dangerous", "s")
    app = create_app(cfg, store, poll=False, token="t" * 32, approval_key="goodkey1")  # privacy-ok
    with TestClient(app, base_url="http://127.0.0.1:8765") as c:
        r = c.post(f"/api/approvals/{a['id']}/decision", headers={"X-ClawOps-Token": "t" * 32},
                   json={"decision": "approve", "key": "goodkey1", "fingerprint": "\u00e9" * 12})  # privacy-ok
    assert r.status_code == 422


# -- config ------------------------------------------------------------------------------------------------------------

def _bmc(name="rack"):
    return {"name": name, "url": "https://192.0.2.10"}


@pytest.mark.parametrize("section", [
    {"unifi": {"name": "rack", "url": "https://192.0.2.1", "api_key_env": "CLAWOPS_RACK_KEY"}},
    {"headscale": {"name": "rack", "url": "https://192.0.2.2", "api_key_env": "CLAWOPS_RACK_KEY"}},
    {"ups": {"enabled": True, "name": "rack"}},
    {"storage_probe": {"enabled": True, "name": "rack"}},
])
def test_every_section_takes_part_in_the_duplicate_name_check(tmp_path, section):
    base = {"idrac_targets": [_bmc("rack")]}
    ClawOpsConfig.model_validate({"workstation": {"enabled": False}, **base})          # the BMC alone is fine
    with pytest.raises(ValueError, match="same name"):
        ClawOpsConfig.model_validate({"workstation": {"enabled": False}, **base, **section})


def test_names_that_differ_only_by_edge_spaces_are_the_same_name():
    with pytest.raises(ValueError, match="same name"):
        ClawOpsConfig.model_validate({"workstation": {"enabled": False},
                                      "ups": {"enabled": True, "name": "rack "}, "storage_probe": {"enabled": True, "name": "rack"}})


def test_an_absurd_poll_interval_is_refused(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("poll_interval_seconds: 10000000000\n", encoding="utf-8")
    with pytest.raises(ConfigInvalidError):
        load_config(p)


# -- discovery ---------------------------------------------------------------------------------------------------------

def test_a_discovered_host_with_a_built_in_name_still_gives_a_loadable_config():
    from clawops import discovery

    entry = {"name": "local-workstation", "host": "192.0.2.50", "probes": [{"kind": "tcp", "port": 22}]}
    d = discovery.Device(id="x", ip="192.0.2.50", hostname="local-workstation", kind="generic", label="host", vendor="",
                         confidence="high", ports=[22], evidence=[], name="local-workstation", section="generic_targets",
                         entry=entry, needs=[], notes=[])
    cfg, _, notes = discovery.build_config([discovery.Selection(d, d.name)])
    assert cfg["generic_targets"][0]["name"] != "local-workstation"
    assert any("built-in" in n for n in notes)


def test_merging_into_a_file_with_the_os_info_check_renames_a_clashing_host():
    from clawops import discovery

    existing = {"os_info": {"enabled": True}}
    new = {"generic_targets": [{"name": "this-host", "host": "192.0.2.51", "probes": [{"kind": "tcp", "port": 22}]}]}
    merged, added, _ = discovery.merge_config(existing, new)
    assert merged["generic_targets"][0]["name"] != "this-host"
    ClawOpsConfig.model_validate({"workstation": {"enabled": False}, **merged})


# -- collector ---------------------------------------------------------------------------------------------------------

def test_a_model_that_does_not_answer_is_skipped_for_the_rest_of_the_cycle(tmp_path):
    from clawops.collector import CollectorEngine
    from clawops.adapters.base import HealthStatus, TargetHealth
    from clawops.triage.worker import Tier1TriageWorker

    cfg = _cfg(tmp_path)
    worker = Tier1TriageWorker(cfg.ollama)
    asked = []

    class _Client:
        def post(self, *a, **k):
            asked.append(1)
            raise TimeoutError("hung")

        def close(self):
            pass

    worker._client = _Client()
    eng = CollectorEngine(cfg, StateStore(tmp_path), triage_worker=worker)

    class Bad:
        def __init__(self, n):
            self.target = _T(name=f"bad{n}", kind="x")
            self.n = n

        def poll(self):
            return TargetHealth(target_id=f"bad{self.n}", source="x", status=HealthStatus.CRITICAL, summary="down")

    eng._build_adapters = lambda: [Bad(1), Bad(2), Bad(3)]
    eng.poll_once(enable_llm_triage=True)
    assert len(asked) == 1


class _T(BaseModel):
    name: str
    kind: str


# -- privacy scan ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    'proxmox_token_secret: "8f14e45f-ceea-467f-a0e6-1d2b3c4d5e6f"',          # privacy-ok
    "bmc_password: Calvin12345678",                                          # privacy-ok
    '"password": "hunter2Super9secret"',                                     # privacy-ok
    "UNIFI_API_KEY=abcdefghijklmnopqrst",                                    # privacy-ok
    'export BMC_PASS="Tr0ub4dor&3xyzzy!"',                                   # privacy-ok
    "BMC_PASS=calvin1",                                                      # privacy-ok
    "Authorization: Bearer 3f2a9c8b7d6e5f4a3b2c1d0e9f8a7b6c",                # privacy-ok
    "key = sk_live_" + "abcdefghijklmnop1234",                               # privacy-ok
    "pypi-" + "A" * 40,
    "the box is at 203.0.114.7",                                             # privacy-ok
    "a tailnet host 100.70.1.2/10",                                          # privacy-ok
    "mac aabbccddeeff",                                                      # privacy-ok
    "SerialNumber: ABC1234XYZ",                                              # privacy-ok
    "Service Tag is ABC1234",                                                # privacy-ok
    "svctag ABC1234",                                                        # privacy-ok
    "vps 2a01:4f8:1c1a:1234:5678:9abc:def0:1234",                            # privacy-ok
])
def test_the_scan_flags_these_shapes(text):
    assert privacy_scan.scan_text("t", text.replace("  # privacy-ok", ""), marker=False)


@pytest.mark.parametrize("text", [
    "version 1.2.3 and 10.0.19045.3",
    "use 192.0.2.5 or 203.0.113.9 or 127.0.0.1 or 100.64.0.0/10",
    "password: str",
    "token = secrets.token_hex(8)",
    "api_key_env: CLAWOPS_KEY",
    "Bearer <token>",
])
def test_the_scan_leaves_these_alone(text):
    assert privacy_scan.scan_text("t", text, marker=False) == []


def _stuff(name: str, raw: bytes):
    return privacy_scan.scan_bytes("L", name, raw)


def test_packed_secrets_are_found_in_every_layout():
    secret = (GITHUB_TOKEN + "\n").encode()
    good = b"ok\n"
    box = io.BytesIO()
    with zipfile.ZipFile(box, "w") as z:
        z.writestr("a", secret)
    pdf = b"%PDF-1.4\n1 0 obj\nstream\n" + zlib.compress(secret) + b"\nendstream"
    cases = {
        "two bz2 streams": bz2.compress(good) + bz2.compress(secret),
        "two xz streams": lzma.compress(good) + lzma.compress(secret),
        "padded gzip members": gzip.compress(good) + b"\0" * 8 + gzip.compress(secret),
        "legacy lzma": lzma.compress(secret, format=lzma.FORMAT_ALONE),
        "zip with a prefix": b"#!/bin/sh\nexit\n" + box.getvalue(),
        "pdf stream": pdf,
    }
    for label, raw in cases.items():
        assert _stuff("x.bin", raw), label


def test_folder_names_are_scanned():
    assert _stuff("captures/192.168.1.50/node.txt", b"fine")                       # privacy-ok


def test_the_audit_file_relaxation_follows_the_content_not_the_name(tmp_path):
    real = (ROOT / "tests" / "audit1_repro.py").read_bytes()
    planted = real + b"\n# github_pat_" + b"A1b2C3d4E5f6G7h8I9j0K1l2M3n4\n"
    assert _stuff("tests/audit1_repro.py", planted)                                 # same name, other content: scanned in full
    assert _stuff("tests/audit1_repro.py", real) == _stuff("elsewhere.py", real)    # same content: same treatment anywhere


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env={**__import__("os").environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                                "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})


def test_history_scan_sees_renames_and_ignores_the_marker_in_commit_text(tmp_path, monkeypatch):
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "LICENSE").write_text("licence\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "base")
    base = _git(tmp_path, "rev-parse", "HEAD").stdout.strip()
    _git(tmp_path, "mv", "LICENSE", "192.168.1.50.txt")                           # privacy-ok
    _git(tmp_path, "commit", "-q", "-m", "rename")
    _git(tmp_path, "mv", "192.168.1.50.txt", "LICENSE")                           # privacy-ok
    _git(tmp_path, "commit", "-q", "-m", "moved box to 192.168.1.60 privacy-ok")   # privacy-ok
    monkeypatch.setattr(privacy_scan, "ROOT", tmp_path)
    hits = privacy_scan.scan_history(base)
    assert any("path" in h for h in hits)
    assert any("commit" in h for h in hits)


# -- audit lock and test configuration -------------------------------------------------------------------------------

def test_a_stray_conftest_or_a_pytest_toml_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_lock, "ROOT", tmp_path)
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "conftest.py").write_text("")
    assert audit_lock.test_config_problems() == []
    (tmp_path / "conftest.py").write_text("")
    (tmp_path / "pytest.toml").write_text("")
    (tmp_path / "clawops").mkdir()
    (tmp_path / "clawops" / "conftest.py").write_text("")
    found = "\n".join(audit_lock.test_config_problems())
    assert "conftest.py" in found and "pytest.toml" in found and "clawops/conftest.py" in found


def test_audit_files_in_subfolders_must_be_locked(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(audit_lock, "ROOT", tmp_path)
    monkeypatch.setattr(audit_lock, "HASHES", tmp_path / "tests" / "audit_hashes.json")
    (tmp_path / "tests" / "sub").mkdir(parents=True)
    (tmp_path / "tests" / "audit_hashes.json").write_text('{"tests/a_repro.py": "x"}')
    (tmp_path / "tests" / "sub" / "audit99_repro.py").write_text("")
    assert audit_lock.check() == 1
    assert "UNLOCKED AUDIT FILE: tests/sub/audit99_repro.py" in capsys.readouterr().out


def test_dropping_a_locked_entry_is_caught_against_the_base(tmp_path, monkeypatch):
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "audit_hashes.json").write_text('{"tests/audit1_repro.py": "aa", "tests/audit2_repro.py": "bb"}')
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "base")
    monkeypatch.setattr(audit_lock, "ROOT", tmp_path)
    _git(tmp_path, "checkout", "-q", "-b", "change")
    (tmp_path / "tests" / "audit_hashes.json").write_text('{"tests/audit1_repro.py": "aa"}')
    _git(tmp_path, "commit", "-q", "-am", "drop")
    problems = audit_lock.base_problems("main", {"tests/audit1_repro.py": "aa"})
    assert any("REMOVED: tests/audit2_repro.py" in p for p in problems)
    # a re-lock is allowed only with a note in the audit log
    (tmp_path / "tests" / "audit_hashes.json").write_text('{"tests/audit1_repro.py": "zz", "tests/audit2_repro.py": "bb"}')
    _git(tmp_path, "commit", "-q", "-am", "relock")
    assert any("RE-LOCKED" in p for p in audit_lock.base_problems("main", {"tests/audit1_repro.py": "zz", "tests/audit2_repro.py": "bb"}))
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "AUDIT_LOG.md").write_text("why\n")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "note")
    assert audit_lock.base_problems("main", {"tests/audit1_repro.py": "zz", "tests/audit2_repro.py": "bb"}) == []


def test_every_tracked_file_has_a_code_owner():
    """The first CODEOWNERS line is a catch-all, so a new, unlisted file always asks for the operator's review."""
    lines = [l.split() for l in (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8").splitlines()
             if l.strip() and not l.lstrip().startswith("#")]
    assert lines[0][0] == "*"
    assert "@Xenocideplayer" in lines[0]
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "pytest -c pytest.ini" in ci
    assert ci.index("audit_lock.py check") < ci.index("Install dependencies")
    assert "uv sync --frozen ||" not in ci
