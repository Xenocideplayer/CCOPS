"""Atomic in-place self-updater with OpenShell policy lint, health verification, and auto-rollback."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from clawops.adapters.unifi import WanState
from clawops.config import SelfUpdateConfig
from clawops.scrubber import redact_text
from clawops.store import StateStore

_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
# Audit #14 U11: refuse unencrypted/unauthenticated http:// and git:// repo transports
_SAFE_URL_SCHEMES = ("https://", "ssh://", "file://")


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


def _redact_err(msg: object) -> str:
    """Redact any embedded URL credentials or secrets from updater error strings (Audit #14 U10)."""
    return redact_text(str(msg))[0]


def _validate_repo_url(repo_url: str) -> str:
    """Reject hostile or unencrypted git URLs before any git call (Audit #5 U9, #14 U10-U11)."""
    clean = repo_url.strip()
    if not clean:
        raise ValueError("self_update.repo_url is empty")
    if any(ord(ch) < 32 for ch in clean):
        raise ValueError("repo_url contains control characters")
    if clean.startswith("-"):
        raise ValueError("repo_url must not start with '-'")
    lower = clean.lower()
    if lower.startswith("ext::") or "::" in clean.split("/", 1)[0]:
        raise ValueError("git remote helper syntax ('ext::') is forbidden")
    if "://" in clean:
        if not lower.startswith(_SAFE_URL_SCHEMES):
            raise ValueError(f"unsupported or insecure repo_url scheme: {_redact_err(clean)}")
        return clean
    # Allow local filesystem paths only if not looking like a remote helper or option
    if not Path(clean).exists():
        # Still allow SCP-like git@host:path only when clearly safe
        if re.match(r"^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+:[A-Za-z0-9_./-]+$", clean):
            return clean
        raise ValueError(f"repo_url path does not exist or is invalid: {_redact_err(clean)}")
    return clean


def _validate_branch(branch: str) -> str:
    clean = branch.strip()
    if not clean or clean.startswith("-") or ".." in clean or not _BRANCH_RE.match(clean):
        raise ValueError(f"invalid branch name: {branch!r}")
    return clean


class AtomicSelfUpdater:
    """Safely updates ClawOps in place using release directories + atomic symlink swaps."""

    def __init__(
        self,
        config: SelfUpdateConfig,
        store: StateStore,
        wan_state_fn: Callable[[], WanState] | None = None,
        policy_lint_fn: Callable[[Path], tuple[bool, str]] | None = None,
        health_check_fn: Callable[[Path], tuple[bool, str]] | None = None,
        git_timeout_s: float = 60.0,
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
        self._git_timeout_s = git_timeout_s

    def _load_blacklist(self) -> dict[str, str]:
        """Load anti-boot-loop blacklist; fails closed on corrupt/unreadable JSON (U6)."""
        if not self.blacklist_path.exists():
            return {}
        raw = self.blacklist_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("failed_revisions.json must be a JSON object")
        return {str(k): str(v) for k, v in data.items()}

    def _record_blacklist(self, revision: str, reason: str) -> None:
        self.install_root.mkdir(parents=True, exist_ok=True)
        try:
            bl = self._load_blacklist()
        except Exception:
            bl = {}
        bl[revision] = reason
        tmp = self.blacklist_path.parent / f".failed_revisions.json.{os.getpid()}.tmp"
        tmp.write_text(json.dumps(bl, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.blacklist_path)

    def active_revision(self) -> str | None:
        if not self.current_link.is_symlink():
            return None
        return self.current_link.resolve().name

    @staticmethod
    def _default_policy_lint(staged_dir: Path, timeout_s: float = 30.0) -> tuple[bool, str]:
        """Lint EVERY openshell/*.yaml|*.yml file in the staged release; fail closed if policy.yaml or openshell is missing (U8)."""
        openshell_dir = staged_dir / "openshell"
        policies = sorted(
            [*openshell_dir.glob("*.yaml"), *openshell_dir.glob("*.yml")]
        ) if openshell_dir.is_dir() else []
        if not policies or not (openshell_dir / "policy.yaml").is_file():
            return False, "openshell/policy.yaml missing from release (fail-closed)"
        openshell_bin = shutil.which("openshell")
        if not openshell_bin:
            return False, "openshell binary not on PATH; cannot validate sandbox policies (fail-closed)"
        for policy in policies:
            proc = subprocess.run(
                [openshell_bin, "policy", "lint", str(policy)],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip() or "openshell policy lint failed"
                return False, f"{policy.name}: {err}"
        return True, f"openshell policy lint passed ({len(policies)} policies)"

    def _default_health_check(self, active_dir: Path) -> tuple[bool, str]:
        """Compile EVERY .py module in clawops/ within health_check_timeout_s (U3, U4)."""
        pkg_dir = active_dir / "clawops"
        init_marker = pkg_dir / "__init__.py"
        if not init_marker.exists():
            return False, f"missing package entrypoint: {init_marker}"
        py_files = sorted(str(p) for p in pkg_dir.rglob("*.py"))
        if not py_files:
            return False, f"no python modules found under {pkg_dir}"
        proc = subprocess.run(
            [sys.executable, "-m", "py_compile", *py_files],
            capture_output=True,
            text=True,
            timeout=self.config.health_check_timeout_s,
            check=False,
        )
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip() or "py_compile failed"
        return True, f"verified syntax for {len(py_files)} module(s)"

    def _resolve_remote_head(self, repo_url: str, branch: str) -> str:
        target_ref = f"refs/heads/{branch}"
        proc = subprocess.run(
            ["git", "ls-remote", "--", repo_url, target_ref],
            capture_output=True,
            text=True,
            timeout=self._git_timeout_s,
            check=True,
        )
        for ln in proc.stdout.splitlines():
            parts = ln.strip().split()
            if len(parts) >= 2 and parts[1] == target_ref:
                return parts[0][:12]
        raise RuntimeError(f"branch '{branch}' not found in {_redact_err(repo_url)}")

    def _stage_revision(self, repo_url: str, branch: str, revision: str) -> Path:
        """Clone into a temp dir first (U5), checkout exact resolved revision (U1), then place atomically."""
        self.releases_dir.mkdir(parents=True, exist_ok=True)
        tmp_stage = self.releases_dir / f".staging-{revision}-{os.getpid()}"
        if tmp_stage.exists():
            shutil.rmtree(tmp_stage, ignore_errors=True)
        try:
            subprocess.run(
                ["git", "clone", "--no-recurse-submodules", "--branch", branch, "--", repo_url, str(tmp_stage)],
                capture_output=True,
                text=True,
                timeout=self._git_timeout_s,
                check=True,
            )
            # Pin exact resolved revision so concurrent pushes during clone never mismatch dir label (U1)
            head_proc = subprocess.run(
                ["git", "-C", str(tmp_stage), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=self._git_timeout_s,
                check=True,
            )
            actual_short = head_proc.stdout.strip()[:12]
            if actual_short != revision:
                subprocess.run(
                    ["git", "-C", str(tmp_stage), "checkout", "--detach", revision],
                    capture_output=True,
                    text=True,
                    timeout=self._git_timeout_s,
                    check=True,
                )
                verify_proc = subprocess.run(
                    ["git", "-C", str(tmp_stage), "rev-parse", "HEAD"],
                    capture_output=True,
                    text=True,
                    timeout=self._git_timeout_s,
                    check=True,
                )
                actual_short = verify_proc.stdout.strip()[:12]
                if actual_short != revision:
                    raise RuntimeError(f"checked out {actual_short} != expected {revision}")

            # Wave-2: reject any symlink in staged repo pointing outside staged root
            stage_root = tmp_stage.resolve()
            for root_str, dirs, files in os.walk(tmp_stage, followlinks=False):
                # Skip git internal directory
                if ".git" in dirs:
                    dirs.remove(".git")
                root_path = Path(root_str)
                for entry in dirs + files:
                    p = root_path / entry
                    if p.is_symlink():
                        resolved = p.resolve()
                        try:
                            resolved.relative_to(stage_root)
                        except ValueError as exc:
                            raise RuntimeError(
                                f"staged release contains symlink escaping repo root: {p.name}"
                            ) from exc

            final_dir = self.releases_dir / revision
            protected: set[Path] = set()
            for link in (self.current_link, self.previous_link):
                if link.is_symlink():
                    protected.add(link.resolve())

            if final_dir.exists():
                if final_dir.resolve() in protected:
                    # Keep protected previous/current intact; reuse verified existing dir
                    shutil.rmtree(tmp_stage, ignore_errors=True)
                    return final_dir
                shutil.rmtree(final_dir)
            # Preserve local operator config (config/clawops.local.yaml) across atomic release swaps
            if self.current_link.is_symlink():
                prev_cfg = self.current_link.resolve() / "config" / "clawops.local.yaml"
                dst_cfg = tmp_stage / "config" / "clawops.local.yaml"
                if prev_cfg.is_file() and not prev_cfg.is_symlink() and not dst_cfg.exists():
                    dst_cfg.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(prev_cfg, dst_cfg)
                    try:
                        os.chmod(dst_cfg, 0o600)
                    except OSError:
                        pass
            tmp_stage.rename(final_dir)
            return final_dir
        except Exception:
            shutil.rmtree(tmp_stage, ignore_errors=True)
            raise

    def _prune_old_releases(self) -> None:
        if not self.releases_dir.exists():
            return
        protected: set[Path] = set()
        for link in (self.current_link, self.previous_link):
            if link.is_symlink():
                protected.add(link.resolve())
        dirs = sorted(
            [p for p in self.releases_dir.iterdir() if p.is_dir() and not p.name.startswith(".")],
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

        # 0. Validate repo_url & branch BEFORE any git call (U9, U10, U11)
        try:
            effective_repo = _validate_repo_url(repo_url or self.config.repo_url)
            effective_branch = _validate_branch(branch or self.config.branch)
        except ValueError as exc:
            return SelfUpdateResult(
                status="failed",
                previous_revision=prev_rev,
                target_revision=None,
                active_revision=prev_rev,
                reason=_redact_err(exc),
                timeline=timeline,
            )

        # 1. Dual-WAN gate (fail closed when require_primary_wan=True and no probe supplied — U7)
        if self.config.require_primary_wan:
            if self._wan_state_fn is None:
                reason = "deferred self-update: require_primary_wan=True but no WAN state probe is configured"
                self.store.record_action("clawops-self", "self_update", "deferred", {"reason": reason})
                return SelfUpdateResult(
                    status="deferred",
                    previous_revision=prev_rev,
                    target_revision=None,
                    active_revision=prev_rev,
                    reason=reason,
                    timeline=timeline + ["DEFERRED"],
                )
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

        # 1b. Load anti-boot-loop blacklist (fail closed if corrupt/unreadable — U6)
        try:
            blacklist = self._load_blacklist()
        except Exception as exc:
            reason = f"corrupt failed_revisions.json (fail-closed): {exc}"
            self.store.record_action("clawops-self", "self_update", "failed", {"reason": reason})
            return SelfUpdateResult(
                status="failed",
                previous_revision=prev_rev,
                target_revision=None,
                active_revision=prev_rev,
                reason=reason,
                timeline=timeline + ["FAILED"],
            )

        # 2. Resolve target revision & check blacklist
        try:
            target_rev = self._resolve_remote_head(effective_repo, effective_branch)
        except Exception as exc:
            return SelfUpdateResult(
                status="failed",
                previous_revision=prev_rev,
                target_revision=None,
                active_revision=prev_rev,
                reason=f"failed to resolve remote revision: {_redact_err(exc)}",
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

        # 3. Stage new release directory safely without touching previous/current (U1, U5)
        timeline.append("STAGE")
        try:
            staged_dir = self._stage_revision(effective_repo, effective_branch, target_rev)
        except Exception as exc:
            return SelfUpdateResult(
                status="failed",
                previous_revision=prev_rev,
                target_revision=target_rev,
                active_revision=prev_rev,
                reason=f"staging failed: {_redact_err(exc)}",
                timeline=timeline,
            )

        # 4. Pre-swap OpenShell policy lint across all policies (U8)
        timeline.append("POLICY_LINT")
        try:
            lint_ok, lint_msg = self._policy_lint_fn(staged_dir)
        except Exception as exc:
            lint_ok, lint_msg = False, f"policy lint raised: {exc}"

        if not lint_ok:
            protected_paths = {
                link.resolve() for link in (self.current_link, self.previous_link) if link.is_symlink()
            }
            if staged_dir.resolve() not in protected_paths:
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

        # 6. Post-swap health verification (guard exceptions so any crash rolls back — U2)
        timeline.append("VERIFY")
        try:
            health_ok, health_msg = self._health_check_fn(self.current_link.resolve())
        except Exception as exc:
            health_ok, health_msg = False, f"health check exception: {exc}"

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
