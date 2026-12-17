"""Audit 5 repros: clawops/updater.py (atomic self-update, lint gate, rollback).

Oracle: real git repositories, real symlinks and the real AtomicSelfUpdater. Needs a
platform that can create symlinks (Linux/CI; not default Windows). Tests that need a
POSIX shell stub skip on Windows. Each test FAILS (RED) until fixed.
See docs/AUDIT_LOG.md rows U1-U9.
"""
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import clawops.updater as updater_mod
from clawops.adapters.unifi import WanState
from clawops.config import SelfUpdateConfig
from clawops.store import StateStore
from clawops.updater import AtomicSelfUpdater

OK = lambda *_: (True, "ok")  # noqa: E731


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()


def make_repo(path, files):
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-b", "main")
    git(path, "config", "user.email", "t@example.invalid")
    git(path, "config", "user.name", "t")
    return commit(path, files, "init")


def commit(path, files, msg):
    for rel, text in files.items():
        f = path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    git(path, "add", ".")
    git(path, "commit", "-m", msg)
    return git(path, "rev-parse", "HEAD")[:12]


GOOD = {"clawops/__init__.py": '__version__ = "1"\n'}


def make_updater(tmp_path, repo, cls=AtomicSelfUpdater, wan=lambda: WanState.PRIMARY_HEALTHY, **kw):
    cfg = SelfUpdateConfig(repo_url=str(repo), branch="main", install_root=tmp_path / "root", require_primary_wan=True)
    kw.setdefault("policy_lint_fn", OK)
    return cls(config=cfg, store=StateStore(tmp_path / "state"), wan_state_fn=wan, **kw)


# U1: updater.py:115-136 resolves the head with ls-remote, then clones the branch head later.
# A push in between makes the release directory (named for the old revision) contain newer code.
def test_u1_release_dir_name_matches_checked_out_commit(tmp_path):
    repo = tmp_path / "up"
    make_repo(repo, GOOD)

    class Racy(AtomicSelfUpdater):
        def _resolve_remote_head(self, url, branch):
            rev = super()._resolve_remote_head(url, branch)
            commit(repo, {"clawops/__init__.py": '__version__ = "2"\n'}, "pushed during update")
            return rev

    up = make_updater(tmp_path, repo, cls=Racy, health_check_fn=OK)
    up.apply_update()
    current = tmp_path / "root" / "current"
    actual = git(current.resolve(), "rev-parse", "HEAD")[:12]
    assert current.resolve().name == actual, "release dir is labelled for a commit it does not contain"


# U2: updater.py:283 calls the health check after the swap with no try/except. An exception
# leaves `current` on the unverified release, with no rollback and no blacklist entry.
def test_u2_health_check_exception_rolls_back(tmp_path):
    repo = tmp_path / "up"
    rev1 = make_repo(repo, GOOD)
    make_updater(tmp_path, repo, health_check_fn=OK).apply_update()
    commit(repo, {"clawops/__init__.py": '__version__ = "2"\n'}, "next")

    def boom(_):
        raise RuntimeError("health probe crashed")

    up = make_updater(tmp_path, repo, health_check_fn=boom)
    try:
        res = up.apply_update()
    except Exception:
        res = None
    assert up.active_revision() == rev1, "unverified release left active after health-check crash"
    assert res is not None and res.status == "rolled_back"


# U3: updater.py:100-113 default health check only py_compiles clawops/__init__.py, so a release
# with a broken module elsewhere is committed as "updated".
@pytest.mark.skipif(os.name == "nt", reason="uses python3 from PATH")
def test_u3_default_health_check_rejects_broken_module(tmp_path):
    repo = tmp_path / "up"
    rev1 = make_repo(repo, {**GOOD, "clawops/collector.py": "x = 1\n"})
    up = make_updater(tmp_path, repo)
    assert up.apply_update().status == "updated"
    commit(repo, {"clawops/collector.py": "def broken(:\n"}, "broken collector")
    res = up.apply_update()
    assert res.status == "rolled_back" and up.active_revision() == rev1


# U4: no subprocess call (git ls-remote, git clone, openshell lint, py_compile) has a timeout,
# so a stalled remote hangs the oneshot unit forever. config.health_check_timeout_s is unused.
def test_u4_every_subprocess_call_has_a_timeout(tmp_path, monkeypatch):
    repo = tmp_path / "up"
    make_repo(repo, GOOD)
    calls = []
    real = subprocess.run

    def spy(*a, **k):
        calls.append((a[0][:3] if a else k.get("args"), k.get("timeout")))
        return real(*a, **k)

    monkeypatch.setattr(updater_mod.subprocess, "run", spy)
    make_updater(tmp_path, repo).apply_update()
    assert calls, "expected git calls"
    missing = [c for c, t in calls if t is None]
    assert not missing, f"calls without timeout: {missing}"


# U5: updater.py:128-129 deletes releases/<rev> before re-cloning. If that revision is the one
# `previous` points at and the clone fails, the rollback target is gone.
def test_u5_failed_restage_does_not_destroy_previous_release(tmp_path):
    repo = tmp_path / "up"
    rev1 = make_repo(repo, GOOD)
    make_updater(tmp_path, repo, health_check_fn=OK).apply_update()
    commit(repo, {"clawops/__init__.py": '__version__ = "2"\n'}, "next")
    make_updater(tmp_path, repo, health_check_fn=OK).apply_update()
    prev = tmp_path / "root" / "previous"
    assert prev.resolve().name == rev1 and prev.resolve().is_dir()

    class Stale(AtomicSelfUpdater):
        def _resolve_remote_head(self, url, branch):
            return rev1  # remote "moved back" to the previous revision

    up = make_updater(tmp_path, repo, cls=Stale, health_check_fn=OK)
    up.apply_update(branch="no-such-branch")  # clone fails
    assert prev.resolve().is_dir(), "previous release directory was deleted before the clone succeeded"


# U6: updater.py:62-69 treats an unreadable blacklist as empty, silently discarding the
# anti-boot-loop memory (a crash mid-write at :75 produces exactly this file).
def test_u6_corrupt_blacklist_fails_closed(tmp_path):
    repo = tmp_path / "up"
    make_repo(repo, GOOD)
    root = tmp_path / "root"
    root.mkdir()
    (root / "failed_revisions.json").write_text('{"deadbeef0000": "health che', encoding="utf-8")
    res = make_updater(tmp_path, repo, health_check_fn=OK).apply_update()
    assert res.status != "updated", "updater proceeded with an unreadable blacklist"


# U7: updater.py:177 only applies the Dual-WAN gate if a wan_state_fn was supplied, so
# require_primary_wan=True silently does nothing when the caller omits it.
def test_u7_require_primary_wan_without_probe_fails_closed(tmp_path):
    repo = tmp_path / "up"
    make_repo(repo, GOOD)
    up = make_updater(tmp_path, repo, wan=None, health_check_fn=OK)
    assert up.apply_update().status != "updated"


# U8: updater.py:84 lints only openshell/policy.yaml. The WAN2 lockdown and Headscale policies
# are hot-loaded onto live sandboxes and never linted. Also, a missing openshell binary skips
# the lint (:88-89) instead of failing closed.
@pytest.mark.skipif(os.name == "nt", reason="POSIX shell stub")
def test_u8_lint_covers_every_policy_file(tmp_path, monkeypatch):
    staged = tmp_path / "rel"
    (staged / "openshell").mkdir(parents=True)
    names = ["policy.yaml", "policy-wan2-lockdown.yaml", "policy-headscale.yaml"]
    for n in names:
        (staged / "openshell" / n).write_text("version: 1\n")
    log = tmp_path / "argv.log"
    stub = tmp_path / "bin" / "openshell"
    stub.parent.mkdir()
    stub.write_text(f'#!/bin/sh\necho "$@" >> "{log}"\nexit 0\n')
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{stub.parent}{os.pathsep}{os.environ['PATH']}")
    AtomicSelfUpdater._default_policy_lint(staged)
    seen = log.read_text() if log.exists() else ""
    assert all(n in seen for n in names), seen


def test_u8b_missing_openshell_binary_fails_closed(tmp_path, monkeypatch):
    staged = tmp_path / "rel"
    (staged / "openshell").mkdir(parents=True)
    (staged / "openshell" / "policy.yaml").write_text("version: 1\n")
    monkeypatch.setattr(updater_mod.shutil, "which", lambda *_a, **_k: None)
    ok, _msg = AtomicSelfUpdater._default_policy_lint(staged)
    assert ok is False


# U9: updater.py:117,131 pass repo_url to git unchecked. A value starting with "-" is parsed
# as a git option (e.g. --upload-pack=<cmd>); ext:: runs a helper command. Reject before any call.
@pytest.mark.parametrize("url", ["--upload-pack=touch /tmp/pwned", "ext::sh -c id"])
def test_u9_hostile_repo_url_rejected_before_git(tmp_path, monkeypatch, url):
    repo = tmp_path / "up"
    make_repo(repo, GOOD)
    calls = []
    real = subprocess.run
    monkeypatch.setattr(updater_mod.subprocess, "run", lambda *a, **k: (calls.append(a), real(*a, **k))[1])
    up = make_updater(tmp_path, repo, health_check_fn=OK)
    res = up.apply_update(repo_url=url)
    assert res.status == "failed"
    assert not [c for c in calls if url in str(c)], "hostile URL was handed to git"
