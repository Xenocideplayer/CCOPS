"""Tests for the atomic in-place self-updater (symlink swap, auto-rollback, anti-boot-loop)."""

from __future__ import annotations

import subprocess
from pathlib import Path

from clawops.adapters.unifi import WanState
from clawops.config import SelfUpdateConfig
from clawops.store import StateStore
from clawops.updater import AtomicSelfUpdater


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_local_repo(repo_dir: Path, init_py_content: str) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.email", "test@clawops.local")
    _git(repo_dir, "config", "user.name", "ClawOps Test")
    (repo_dir / "clawops").mkdir(parents=True, exist_ok=True)
    (repo_dir / "clawops" / "__init__.py").write_text(init_py_content, encoding="utf-8")
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "initial release")
    return _git(repo_dir, "rev-parse", "HEAD")[:12]


def _commit_update(repo_dir: Path, init_py_content: str, message: str) -> str:
    (repo_dir / "clawops" / "__init__.py").write_text(init_py_content, encoding="utf-8")
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", message)
    return _git(repo_dir, "rev-parse", "HEAD")[:12]


def test_atomic_self_update_clean_upgrade_rollback_blacklist_and_wan2_deferral(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "upstream-repo"
    install_root = tmp_path / "install-root"
    store = StateStore(tmp_path / "state")

    rev1 = _init_local_repo(repo, '__version__ = "0.1.0"\n')

    wan_state = {"val": WanState.PRIMARY_HEALTHY}
    cfg = SelfUpdateConfig(
        repo_url=str(repo),
        branch="main",
        install_root=install_root,
        require_primary_wan=True,
    )
    updater = AtomicSelfUpdater(
        config=cfg,
        store=store,
        wan_state_fn=lambda: wan_state["val"],
        policy_lint_fn=lambda _: (True, "ok"),
    )

    # 1. Clean initial install -> current points to rev1
    res1 = updater.apply_update()
    assert res1.status == "updated"
    assert res1.active_revision == rev1
    assert (install_root / "current").is_symlink()

    # 2. Up-to-date check is a no-op
    noop = updater.apply_update()
    assert noop.status == "up_to_date"

    # 3. Backup WAN2 defers self-update
    rev2 = _commit_update(repo, "def broken(:\n", "broken syntax release")
    wan_state["val"] = WanState.BACKUP_FAILOVER
    deferred = updater.apply_update()
    assert deferred.status == "deferred"
    assert updater.active_revision() == rev1

    # 4. Restore WAN1 -> broken rev2 fails health check -> auto-rolls back to rev1 + blacklists rev2
    wan_state["val"] = WanState.PRIMARY_HEALTHY
    rolled = updater.apply_update()
    assert rolled.status == "rolled_back"
    assert rolled.active_revision == rev1
    assert updater.active_revision() == rev1
    assert (install_root / "failed_revisions.json").exists()

    # 5. Anti-boot-loop: re-running skips blacklisted rev2
    skipped = updater.apply_update()
    assert skipped.status == "skipped_blacklisted"
    assert skipped.active_revision == rev1

    # 6. Pre-swap policy lint failure aborts BEFORE swapping symlink
    rev3 = _commit_update(repo, '__version__ = "0.3.0"\n', "bad policy release")
    lint_fail_updater = AtomicSelfUpdater(
        config=cfg,
        store=store,
        wan_state_fn=lambda: WanState.PRIMARY_HEALTHY,
        policy_lint_fn=lambda _: (False, "invalid policy"),
    )
    aborted = lint_fail_updater.apply_update()
    assert aborted.status == "rolled_back"
    assert aborted.active_revision == rev1
    assert rev3 in lint_fail_updater._load_blacklist()

    # 7. Valid rev4 upgrades cleanly and swaps current -> rev4
    rev4 = _commit_update(repo, '__version__ = "0.4.0"\n', "clean release")
    res4 = updater.apply_update()
    assert res4.status == "updated"
    assert res4.active_revision == rev4
    assert (install_root / "previous").resolve().name == rev1


def test_redteam_w2_updater_rejects_symlink_escaping_staged_repo(tmp_path: Path) -> None:
    """Wave-2 regression: a malicious git commit containing a symlink pointing outside the
    staged repository must be rejected before policy lint or symlink swap."""
    repo = tmp_path / "malicious-repo"
    outside_file = tmp_path / "outside-secret.txt"
    outside_file.write_text("SECRET", encoding="utf-8")
    _init_local_repo(repo, '__version__ = "0.1.0"\n')
    (repo / "openshell").mkdir(exist_ok=True)
    (repo / "openshell" / "policy.yaml").symlink_to(outside_file)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "symlink escape")

    store = StateStore(tmp_path / "state")
    updater = AtomicSelfUpdater(
        config=SelfUpdateConfig(repo_url=str(repo), branch="main", install_root=tmp_path / "inst"),
        store=store,
        wan_state_fn=lambda: WanState.PRIMARY_HEALTHY,
        policy_lint_fn=lambda _: (True, "ok"),
        health_check_fn=lambda _: (True, "ok"),
    )
    res = updater.apply_update()
    assert res.status != "updated"
    assert "symlink" in res.reason.lower()
