import json
import urllib.error
import urllib.request

import audit_lock
import privacy_scan
from sim.homelab_sim import HomelabSim


def test_lock_detects_tamper(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_lock, "ROOT", tmp_path)
    monkeypatch.setattr(audit_lock, "HASHES", tmp_path / "h.json")
    f = tmp_path / "a.py"
    f.write_text("x = 1\n")
    assert audit_lock.lock(["a.py"]) == 0
    assert audit_lock.check() == 0
    f.write_text("x = 2\n")
    assert audit_lock.check() == 1
    f.unlink()
    assert audit_lock.check() == 1


def test_lock_ignores_crlf(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_lock, "ROOT", tmp_path)
    monkeypatch.setattr(audit_lock, "HASHES", tmp_path / "h.json")
    f = tmp_path / "a.py"
    f.write_bytes(b"x = 1\n")
    audit_lock.lock(["a.py"])
    f.write_bytes(b"x = 1\r\n")
    assert audit_lock.check() == 0


def test_privacy_scan_flags_and_allows(tmp_path):
    bad = tmp_path / "bad.txt"
    bad.write_text("host 192.168.1.50\nmac aa:bb:cc:dd:ee:ff\nservice tag: ABC1234\nip 100.82.1.2\n")  # privacy-ok
    assert len(privacy_scan.scan_file(bad)) == 4
    ok = tmp_path / "ok.txt"
    ok.write_text("range 100.64.0.0/10\nfake 192.168.0.1 privacy-ok\nversion 1.2.3.4\n")
    assert privacy_scan.scan_file(ok) == []


def test_sim_scenarios_and_read_only():
    with HomelabSim(headscale="node_offline", node="down") as sim:
        nodes = json.load(urllib.request.urlopen(sim.url + "/api/v1/node"))["nodes"]
        assert nodes[0]["online"] is False
        try:
            urllib.request.urlopen(sim.url + "/v1/health")
            assert False, "expected 503"
        except urllib.error.HTTPError as e:
            assert e.code == 503
        req = urllib.request.Request(sim.url + "/v1/maintenance/upgrade", method="POST", data=b"{}")
        try:
            urllib.request.urlopen(req)
            assert False, "expected 403"
        except urllib.error.HTTPError as e:
            assert e.code == 403
