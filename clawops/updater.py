"""Atomic in-place self-updater with OpenShell policy lint, health verification, and auto-rollback."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from clawops.adapters.unifi import WanState
from clawops.config import SelfUpdateConfig
from clawops.store import StateStore


@dataclass(slots=True)
class SelfUpdateResult:
    """Outcome of an atomic in-place ClawOps self-update attempt."""

    status: str  # up_to_date | updated | deferred | skipped_blacklisted | rolled_back | failed
    previous_revision: str | None
    target_revision: str | None
    active_revision: str | None
    reason: str
    timeline: list[str] = field(default_factory=list)


def _atomic_symlink_swap(link_path: Path, target_dir: Path) -> None:
    """Atomically point link_path -> target_dir via temp symlink + os.replace."""
    link_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_link = link_path.parent / f".{link_path.name}.next.{os.getpid()}"
    if tmp_link.exists() or tmp_link.is_symlink():
        tmp_link.unlink()
    tmp_link.symlink_to(target_dir)
    os.replace(tmp_link, link_path)


class AtomicSelfUpdater:
    """Safely updates ClawOps in place using release directories + atomic symlink swaps."""

    def __init__(
        self,
        config: SelfUpdateConfig,
        store: StateStore,
        wan_state_fn: Callable[[], WanState] | None = None,
        policy_lint_fn: Callable[[Path], tuple[bool, str]] | None = None,
        health_check_fn: Callable[[Path], tuple[bool, str]] | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.install_root = Path(config.install_root).expanduser()
        self.releases_dir = self.install_root / "releases"
        self.current_link = self.install_root / "current"
        self.previous_link = self.install_root / "previous"
        self.blacklist_path = self.install_root / "failed_revisions.json"
        self._wan_state_fn = wan_state_fn
        self._policy_lint_fn = policy_lint_fn or self._default_policy_lint
        self._health_check_fn = health_check_fn or self._default_health_check

    def _load_blacklist(self) -> dict[str, str]:
        if not self.blacklist_path.exists():
            return {}
        try:
            data = json.loads(self.blacklist_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def _record_blacklist(self, revision: str, reason: str) -> None:
        self.install_root.mkdir(parents=True, exist_ok=True)
        bl = self._load_blacklist()
        bl[revision] = reason
        self.blacklist_path.write_text(json.dumps(bl, indent=2, sort_keys=True), encoding="utf-8")

    def active_revision(self) -> str | None:
        if not self.current_link.is_symlink():
            return None
        return self.current_link.resolve().name

    @staticmethod
    def _default_policy_lint(staged_dir: Path) -> tuple[bool, str]:
        policy = staged_dir / "openshell" / "policy.yaml"
        if not policy.exists():
            return True, "no policy file in release"
        openshell_bin = shutil.which("openshell")
        if not openshell_bin:
            return True, "openshell binary not on PATH; skipped policy lint"
        proc = subprocess.run(
            [openshell_bin, "policy", "lint", str(policy)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return True, "openshell policy lint passed"
        return False, (proc.stderr or proc.stdout).strip() or "openshell policy lint failed"

    @staticmethod
    def _default_health_check(active_dir: Path) -> tuple[bool, str]:
        marker = active_dir / "clawops" / "__init__.py"
        if not marker.exists():
            return False, f"missing package entrypoint: {marker}"
        proc = subprocess.run(
            ["python3", "-m", "py_compile", str(marker)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip() or "py_compile failed"
        return True, "release syntax & entrypoint verified"

    def _resolve_remote_head(self, repo_url: str, branch: str) -> str:
        proc = subprocess.run(
            ["git", "ls-remote", repo_url, f"refs/heads/{branch}"],
            capture_output=True,
            text=True,
            check=True,
        )
        first_line = proc.stdout.strip().splitlines()[0]
        return first_line.split()[0][:12]

    def _stage_revision(self, repo_url: str, branch: str, revision: str) -> Path:
        self.releases_dir.mkdir(parents=True, exist_ok=True)
        staged = self.releases_dir / revision
        if staged.exists():
            shutil.rmtree(staged)
        subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", branch, repo_url, str(staged)],
            capture_output=True,
            text=True,
            check=True,
        )
        return staged

    def _prune_old_releases(self) -> None:
        if not self.releases_dir.exists():
            return
        protected: set[Path] = set()
        for link in (self.current_link, self.previous_link):
            if link.is_symlink():
                protected.add(link.resolve())
        dirs = sorted(
            [p for p in self.releases_dir.iterdir() if p.is_dir()],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        for old_dir in dirs[self.config.keep_releases :]:
            if old_dir.resolve() not in protected:
                shutil.rmtree(old_dir, ignore_errors=True)

    def apply_update(
        self,
        repo_url: str | None = None,
        branch: str | None = None,
        dry_run: bool = False,
    ) -> SelfUpdateResult:
        """Check for a new revision, stage, lint, swap atomically, verify, or auto-rollback."""
        timeline: list[str] = ["PREFLIGHT"]
        prev_rev = self.active_revision()
        effective_repo = repo_url or self.config.repo_url
        effective_branch = branch or self.config.branch

        if not effective_repo:
            return SelfUpdateResult(
                status="failed",
                previous_revision=prev_rev,
                target_revision=None,
                active_revision=prev_rev,
                reason="self_update.repo_url is empty",
                timeline=timeline,
            )

        # 1. Dual-WAN gate
        if self.config.require_primary_wan and self._wan_state_fn is not None:
            wan = self._wan_state_fn()
            if wan != WanState.PRIMARY_HEALTHY:
                reason = f"deferred self-update: Dual-WAN state is '{wan.value}'"
                self.store.record_action("clawops-self", "self_update", "deferred", {"reason": reason})
                return SelfUpdateResult(
                    status="deferred",
                    previous_revision=prev_rev,
                    target_revision=None,
                    active_revision=prev_rev,
                    reason=reason,
                    timeline=timeline + ["DEFERRED"],
                )

        # 2. Resolve target revision & check anti-boot-loop blacklist
        try:
            target_rev = self._resolve_remote_head(effective_repo, effective_branch)
        except Exception as exc:
            return SelfUpdateResult(
                status="failed",
                previous_revision=prev_rev,
                target_revision=None,
                active_revision=prev_rev,
                reason=f"failed to resolve remote revision: {exc}",
                timeline=timeline,
            )

        if target_rev == prev_rev:
            return SelfUpdateResult(
                status="up_to_date",
                previous_revision=prev_rev,
                target_revision=target_rev,
                active_revision=prev_rev,
                reason=f"already on revision {target_rev}",
                timeline=timeline,
            )

        blacklist = self._load_blacklist()
        if target_rev in blacklist:
            reason = (
                f"skipped blacklisted revision {target_rev} "
                f"(previous failure: {blacklist[target_rev]})"
            )
            self.store.record_action(
                "clawops-self", "self_update", "skipped_blacklisted", {"revision": target_rev}
            )
            return SelfUpdateResult(
                status="skipped_blacklisted",
                previous_revision=prev_rev,
                target_revision=target_rev,
                active_revision=prev_rev,
                reason=reason,
                timeline=timeline + ["BLACKLISTED"],
            )

        if dry_run:
            return SelfUpdateResult(
                status="dry_run",
                previous_revision=prev_rev,
                target_revision=target_rev,
                active_revision=prev_rev,
                reason=f"dry-run: would update {prev_rev} -> {target_rev}",
                timeline=timeline + ["DRY_RUN"],
            )

        # 3. Stage new release directory
        timeline.append("STAGE")
        try:
            staged_dir = self._stage_revision(effective_repo, effective_branch, target_rev)
        except Exception as exc:
            return SelfUpdateResult(
                status="failed",
                previous_revision=prev_rev,
                target_revision=target_rev,
                active_revision=prev_rev,
                reason=f"staging failed: {exc}",
                timeline=timeline,
            )

        # 4. Pre-swap OpenShell policy lint
        timeline.append("POLICY_LINT")
        lint_ok, lint_msg = self._policy_lint_fn(staged_dir)
        if not lint_ok:
            shutil.rmtree(staged_dir, ignore_errors=True)
            self._record_blacklist(target_rev, f"policy lint failed: {lint_msg}")
            self.store.record_deployment(
                "clawops-self", prev_rev or "none", target_rev, "rejected_policy_lint", lint_msg
            )
            return SelfUpdateResult(
                status="rolled_back",
                previous_revision=prev_rev,
                target_revision=target_rev,
                active_revision=prev_rev,
                reason=f"aborted before swap: {lint_msg}",
                timeline=timeline + ["ABORTED"],
            )

        # 5. Atomic symlink swap (preserving previous)
        timeline.append("SWAP")
        prev_target = self.current_link.resolve() if self.current_link.is_symlink() else None
        if prev_target is not None:
            _atomic_symlink_swap(self.previous_link, prev_target)
        _atomic_symlink_swap(self.current_link, staged_dir)

        # 6. Post-swap health verification
        timeline.append("VERIFY")
        health_ok, health_msg = self._health_check_fn(self.current_link.resolve())
        if health_ok:
            timeline.append("COMMIT")
            self._prune_old_releases()
            self.store.record_deployment(
                "clawops-self", prev_rev or "none", target_rev, "committed", health_msg
            )
            return SelfUpdateResult(
                status="updated",
                previous_revision=prev_rev,
                target_revision=target_rev,
                active_revision=target_rev,
                reason=f"updated to {target_rev}: {health_msg}",
                timeline=timeline,
            )

        # 7. Automatic rollback + blacklist revision
        timeline.append("ROLLBACK")
        if prev_target is not None:
            _atomic_symlink_swap(self.current_link, prev_target)
        elif self.current_link.is_symlink():
            self.current_link.unlink()

        self._record_blacklist(target_rev, f"health check failed: {health_msg}")
        self.store.record_deployment(
            "clawops-self", prev_rev or "none", target_rev, "rolled_back", health_msg
        )
        self.store.record_action(
            "clawops-self",
            "self_update_rollback",
            "restored",
            {"bad_revision": target_rev, "restored_revision": prev_rev, "reason": health_msg},
        )
        return SelfUpdateResult(
            status="rolled_back",
            previous_revision=prev_rev,
            target_revision=target_rev,
            active_revision=self.active_revision(),
            reason=f"post-swap health failed ({health_msg}); rolled back to {prev_rev}",
            timeline=timeline,
        )
