"""Staged, fail-closed Datacenter Cleanup Orchestrator & Auto-Scrubbed Demo Recorder.

Design principles (safety-first, canary-first, scrubbed export):
1. DRY-RUN BY DEFAULT: `run_datacenter_cleanup()` never deletes anything unless BOTH
   `apply=True` AND `approved=True` are passed AND the target is explicitly listed in
   `config.allowlisted_mutable_targets`.
2. PRE-FLIGHT SAFETY GATES: Live `--apply` is refused (fail-closed) if:
   - Dual-WAN is anything but `primary_healthy`
   - UPS is on battery or low battery
   - Proxmox cluster has lost quorum
   - the state of a configured UniFi, UPS or Proxmox target could not be read
   Each live action must also be judged `safe` by the command gate BEFORE it runs or is sent to
   a node; any other verdict records it as `blocked` and nothing is executed.
3. STRICTLY TYPED, NON-SHELL CLEANUP PRIMITIVES ONLY (`shell=False`):
   - `journal_vacuum`: vacuum systemd journal older than N days (age is the only limit)
   - `pkg_cache`: clean dnf/apt/apk package cache only
   - `tmp_prune`: prune regular stale files under `/tmp` & `/var/tmp` ONLY (never follows
     symlinks, never touches `/etc`, `/var/lib`, `/home`, sockets, or protected prefixes)
   - `docker_dangling`: prune ONLY dangling images & stale build cache — NEVER `docker volume prune`
4. CANARY-FIRST & HALT-ON-DEGRADATION: Processes targets one at a time, checks health after
   each target, and aborts remaining targets on the first failure or regression (a node that was
   already degraded and did not get worse is not a failure).
5. MANDATORY SCRUBBED DEMO RECORDER: Every recorded timeline (`cleanup-timeline.jsonl`) and
   Markdown report (`cleanup-report.md`) has these replaced, and is refused if any is left:
   every IPv4 and IPv6 literal, MAC addresses (with or without separators), serial numbers and
   service tags that follow such a label, dotted hostnames under common or internal domains, and
   the secret formats `clawops.scrubber.redact_text()` knows. Hosts and secrets named in the config
   are replaced literally, and target names become aliases unless host anonymization is turned off.
   NOT covered: bare names that are not in the config, user names and other free text. The console
   and `--json` output of `clawops cleanup` is not anonymized at all.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from clawops.adapters.unifi import WanState
from clawops.config import ClawOpsConfig, RedactionConfig
from clawops.gatekeeper import CommandSafetyGate, GatekeeperVerdict
from clawops.scrubber import redact_text
from clawops.usb_ups import scan_sysfs_usb_ups

ALLOWED_CLEANUP_ACTIONS: tuple[str, ...] = (
    "journal_vacuum",
    "pkg_cache",
    "tmp_prune",
    "docker_dangling",
)
DEFAULT_CLEANUP_ACTIONS: tuple[str, ...] = (
    "journal_vacuum",
    "pkg_cache",
    "tmp_prune",
)

# Protected directory/file prefixes inside /tmp & /var/tmp that tmp_prune must NEVER touch
_PROTECTED_TMP_PREFIXES = (
    ".X11-unix",
    ".ICE-unix",
    ".XIM-unix",
    ".font-unix",
    "systemd-private-",
    "ssh-",
    "tmux-",
    "clawops-",
)

# Strict verifier patterns (mirrors tests/privacy_scan.py) for exported demo bundles
_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private IPv4", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")),
    ("CGNAT/tailnet IP", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")),
    ("MAC address", re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")),
    ("PVEAPIToken", re.compile(r"PVEAPIToken=[^\s\"'<>]{6,}")),
    ("Bearer token", re.compile(r"Bearer\s+(?!<REDACTED)[A-Za-z0-9._\-]{12,}")),
    ("PEM private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("GitHub/OpenAI/AWS key", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")),
)


def _is_ipv6(text: str) -> bool:
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True


# Identifiers redact_text() lets through (it runs on logs, where public addresses are useful). An exported bundle is
# meant to be shown to strangers, so these are replaced too, and then checked for by verify_scrubbed_text().
_EXPORT_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("IPv4 address", re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d|\.\d)"), "[REDACTED_IP]"),
    ("MAC without separators", re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{12}(?![0-9A-Za-z])"), "[REDACTED_MAC]"),
    ("serial or service tag", re.compile(
        r"(?i)(?<![A-Za-z])(service[\s_-]*tag|serial(?:[\s_-]*(?:number|no))?|s/?n)([\s\"'\\:=#_-]+(?:is\s+)?)"
        r"(?=[A-Z0-9-]*\d)[A-Z0-9][A-Z0-9-]{3,}"), r"\1\2[REDACTED_SERIAL]"),
    ("hostname", re.compile(
        r"(?i)(?<![A-Za-z0-9])(?:[a-z0-9_][a-z0-9_-]{0,62}\.){1,8}"
        r"(?:local|localdomain|lan|internal|home|arpa|net|com|org|io|dev|app|cloud|me|co|us|uk|de|ca|au|eu|info|biz|xyz|tech|edu|gov)"
        r"(?![A-Za-z0-9_-])"), "[REDACTED_HOST]"),
)
_IPV6_CANDIDATE_RE = re.compile(r"(?<!\w)(?:[0-9A-Fa-f]{0,4}:){2,8}[0-9A-Fa-f]{0,4}")


def _redact_ipv6(match: re.Match[str]) -> str:
    text = match.group(0)
    if _is_ipv6(text):
        return "[REDACTED_IPV6]"
    if text.endswith(":") and _is_ipv6(text[:-1]):      # "<address>: connection refused"
        return "[REDACTED_IPV6]:"
    if text.startswith(":") and _is_ipv6(text[1:]):      # ":<address>" after a label
        return ":[REDACTED_IPV6]"
    return text


def _redact_for_export(text: str) -> str:
    for _label, pat, repl in _EXPORT_RULES:
        text = pat.sub(repl, text)
    return _IPV6_CANDIDATE_RE.sub(_redact_ipv6, text)


class PrivacyLeakError(RuntimeError):
    """Raised when an exported demo recording fails the post-scrub privacy leak check."""


@dataclass
class PreflightResult:
    safe_to_mutate: bool
    blocked_reasons: list[str] = field(default_factory=list)
    wan_state: str = "unknown"
    ups_on_battery: bool | None = None  # None = unknown
    cluster_quorate: bool | None = None
    usb_ups_detected: list[dict[str, str]] = field(default_factory=list)


@dataclass
class ActionOutcome:
    action: str
    dry_run: bool
    command_preview: str
    gate_verdict: str
    gate_stage: str
    status: str  # planned | applied | blocked | failed
    reclaimable_bytes: int = 0
    reclaimed_bytes: int = 0
    detail: str = ""


@dataclass
class TargetCleanupOutcome:
    target_name: str
    target_kind: str  # workstation | remote_node | proxmox_audit
    allowlisted_mutable: bool
    dry_run: bool
    disk_pct_before: float | None = None
    disk_pct_after: float | None = None
    healthy_after: bool = True
    aborted_remaining: bool = False
    actions: list[ActionOutcome] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass
class DatacenterCleanupReport:
    started_at: str
    finished_at: str
    mode: str  # dry_run | apply
    approved: bool
    preflight: PreflightResult
    targets: list[TargetCleanupOutcome] = field(default_factory=list)
    total_reclaimable_bytes: int = 0
    total_reclaimed_bytes: int = 0
    timeline: list[dict[str, Any]] = field(default_factory=list)
    bundle_dir: str = ""
    verified_clean: bool = False


def validate_cleanup_actions(actions: list[str] | tuple[str, ...]) -> list[str]:
    clean: list[str] = []
    for raw in actions:
        a = str(raw).strip().lower()
        if a not in ALLOWED_CLEANUP_ACTIONS:
            raise ValueError(
                f"Unsupported cleanup action {raw!r}; allowed: {', '.join(ALLOWED_CLEANUP_ACTIONS)}"
            )
        if a not in clean:
            clean.append(a)
    if not clean:
        raise ValueError("At least one cleanup action must be specified.")
    return clean


def _dir_bytes(path: Path) -> int:
    """Measure regular-file bytes inside a directory without following symlinks."""
    if not path.exists() or path.is_symlink() or not path.is_dir():
        return 0
    total = 0
    try:
        for root, dirs, files in os.walk(path, followlinks=False):
            # Prune symlinked subdirectories
            dirs[:] = [d for d in dirs if not (Path(root) / d).is_symlink()]
            for fname in files:
                fpath = Path(root) / fname
                try:
                    st = fpath.lstat()
                    if not fpath.is_symlink() and os.path.isfile(fpath):
                        total += st.st_size
                except OSError:
                    continue
    except OSError:
        return total
    return total


def _run_argv(cmd: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        out = (proc.stdout + "\n" + proc.stderr).strip()
        return proc.returncode, out
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return 127, str(exc)


def execute_local_cleanup_action(
    action: str,
    *,
    dry_run: bool = True,
    max_age_days: int = 7,
    tmp_dirs: tuple[Path, ...] = (Path("/tmp"), Path("/var/tmp")),
    run_fn: Callable[[list[str]], tuple[int, str]] | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> tuple[bool, int, str, str]:
    """Execute one strictly typed, non-shell cleanup primitive locally.

    Returns `(ok, bytes_measured_or_reclaimed, command_preview, scrubbed_detail)`.
    """
    if action not in ALLOWED_CLEANUP_ACTIONS:
        return False, 0, "", f"unsupported cleanup action: {action}"
    days = max(1, min(int(max_age_days), 90))
    runner = run_fn or _run_argv

    if action == "journal_vacuum":
        if not which_fn("journalctl"):
            return True, 0, "journalctl --disk-usage", "journalctl not present on this host"
        if dry_run:
            cmd = ["journalctl", "--disk-usage"]
            rc, out = runner(cmd)
            # journalctl only reports the total, not how much is older than the limit, so nothing is claimed as reclaimable.
            detail = f"{out[:240]} (total size; the part older than {days}d is not measured)"
            return rc == 0, 0, " ".join(cmd), redact_text(detail)[0]
        # Age is the only limit: a size cap would also delete logs newer than max_age_days.
        cmd = ["journalctl", f"--vacuum-time={days}d"]
        rc, out = runner(cmd)
        reclaimed = _parse_freed_bytes(out)
        return rc == 0, reclaimed, " ".join(cmd), redact_text(f"limit applied: older than {days}d. {out[:240]}")[0]

    if action == "pkg_cache":
        for mgr, cache_dir, clean_cmd in (
            ("dnf", Path("/var/cache/dnf"), ["dnf", "clean", "all"]),
            ("apt-get", Path("/var/cache/apt/archives"), ["apt-get", "clean"]),
            ("apk", Path("/var/cache/apk"), ["apk", "cache", "clean"]),
        ):
            if which_fn(mgr):
                before = _dir_bytes(cache_dir)
                if dry_run:
                    return (
                        True,
                        before,
                        " ".join(clean_cmd) + " (dry-run measurement)",
                        f"{mgr} cache measurable size: {round(before / (1024 * 1024), 2)} MiB",
                    )
                rc, out = runner(clean_cmd)
                after = _dir_bytes(cache_dir)
                reclaimed = max(0, before - after)
                return rc == 0, reclaimed, " ".join(clean_cmd), redact_text(out[:240])[0]
        return True, 0, "pkg_cache (none)", "no supported package manager (dnf/apt-get/apk) found"

    if action == "tmp_prune":
        cutoff = time.time() - (days * 86400)
        measured = 0
        removed = 0
        examined = 0
        for base in tmp_dirs:
            if not base.exists() or base.is_symlink() or not base.is_dir():
                continue
            try:
                children = list(base.iterdir())
            except OSError:
                continue
            for entry in children:
                name = entry.name
                if any(name.startswith(pref) for pref in _PROTECTED_TMP_PREFIXES):
                    continue
                try:
                    # NEVER follow symlinks; only inspect/remove stale regular files
                    if entry.is_symlink():
                        continue
                    st = entry.lstat()
                    if not entry.is_file():
                        continue
                    examined += 1
                    if st.st_mtime >= cutoff:
                        continue
                    measured += st.st_size
                    if not dry_run:
                        entry.unlink()
                        removed += st.st_size
                except OSError:
                    continue
        preview = f"tmp_prune --max-age-days={days} (regular files only, no symlinks)"
        if dry_run:
            return (
                True,
                measured,
                preview,
                f"inspected {examined} files; {round(measured / (1024 * 1024), 2)} MiB older than {days}d",
            )
        return (
            True,
            removed,
            preview,
            f"pruned stale regular files ({round(removed / (1024 * 1024), 2)} MiB freed)",
        )

    if action == "docker_dangling":
        if not which_fn("docker"):
            return True, 0, "docker system df", "docker not present on this host"
        if dry_run:
            cmd = ["docker", "system", "df"]
            rc, out = runner(cmd)
            return rc == 0, 0, " ".join(cmd), redact_text(out[:240])[0]
        # STRICTLY dangling images & stale build cache ONLY — NEVER volume prune!
        cmd1 = ["docker", "image", "prune", "-f"]
        cmd2 = ["docker", "builder", "prune", "-f", f"--filter=until={days * 24}h"]
        rc1, out1 = runner(cmd1)
        rc2, out2 = runner(cmd2)
        reclaimed = _parse_freed_bytes(out1) + _parse_freed_bytes(out2)
        detail = redact_text(f"{out1}\n{out2}".strip()[:240])[0]
        return (rc1 == 0 and rc2 == 0), reclaimed, f"{' '.join(cmd1)} ; {' '.join(cmd2)}", detail

    return False, 0, "", "unreachable"


_SIZE_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*([KMGTP]?i?B|[KMGTP])\b", re.I)


def _to_bytes(val: float, unit: str) -> int:
    u = unit.upper().rstrip("IB")
    mult = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4, "P": 1024**5}.get(u, 1)
    return int(val * mult)


def _parse_freed_bytes(text: str) -> int:
    """Sum of every "freed" line: journalctl prints one per journal directory."""
    total = 0
    for line in (text or "").splitlines():
        if any(k in line.lower() for k in ("freed", "reclaimed")):
            m = _SIZE_RE.search(line)
            if m:
                total += _to_bytes(float(m.group(1)), m.group(2))
    return total


_BACKUP_WAN_STATES = (WanState.BACKUP_FAILOVER.value, "wan2_backup")


def evaluate_cleanup_preflight(
    *,
    wan_state: str = WanState.UNKNOWN.value,
    ups_on_battery: bool | None = None,
    cluster_quorate: bool | None = None,
    usb_ups_detected: list[dict[str, str]] | None = None,
    wan_monitored: bool = True,
    ups_monitored: bool = True,
    cluster_monitored: bool = True,
) -> PreflightResult:
    """Fail-closed preflight safety check before any live datacenter mutation.

    A state that could not be read blocks like a bad one. `*_monitored=False` says the config has no such
    target, so there is nothing to read; a bad state still blocks if one is passed anyway.
    """
    reasons: list[str] = []
    if wan_state in _BACKUP_WAN_STATES:
        reasons.append("Dual-WAN is currently on backup WAN-2; mutating cleanup deferred.")
    elif wan_state == WanState.DEGRADED.value:
        reasons.append("Dual-WAN is degraded; mutating cleanup deferred.")
    elif wan_monitored and wan_state != WanState.PRIMARY_HEALTHY.value:
        reasons.append("Dual-WAN state is unknown (probe failed or gave no answer); mutating cleanup refused.")
    if ups_on_battery:
        reasons.append("UPS is on battery power; mutating cleanup refused.")
    elif ups_monitored and ups_on_battery is None:
        reasons.append("UPS state is unknown (probe failed or gave no answer); mutating cleanup refused.")
    if cluster_quorate is False:
        reasons.append("Proxmox cluster does not have quorum; mutating cleanup refused.")
    elif cluster_monitored and cluster_quorate is None:
        reasons.append("Proxmox quorum is unknown (probe failed or gave no answer); mutating cleanup refused.")
    return PreflightResult(
        safe_to_mutate=len(reasons) == 0,
        blocked_reasons=reasons,
        wan_state=wan_state,
        ups_on_battery=ups_on_battery,
        cluster_quorate=cluster_quorate,
        usb_ups_detected=list(usb_ups_detected or []),
    )


def verify_scrubbed_text(text: str) -> list[str]:
    """List every identifier or secret of the kinds in the module docstring that is still in the text."""
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for label, pat in _LEAK_PATTERNS:
            if pat.search(line):
                findings.append(f"line {lineno}: {label}")
        for label, pat, _repl in _EXPORT_RULES:
            if pat.search(line):
                findings.append(f"line {lineno}: {label}")
        if _IPV6_CANDIDATE_RE.sub(_redact_ipv6, line) != line:
            findings.append(f"line {lineno}: IPv6 address")
    return findings


def _collect_sensitive_literals(config: ClawOpsConfig, extra: list[str] | None = None) -> list[str]:
    literals: list[str] = list(extra or [])
    urls: list[str] = []
    if config.unifi:
        urls.append(config.unifi.url)
    if config.headscale:
        urls.append(config.headscale.url)
    for t in config.proxmox_targets:
        urls.append(t.url)
    for t in config.idrac_targets:
        urls.append(t.url)
        if t.ipmitool_host:
            literals.append(t.ipmitool_host)
    for t in config.remote_nodes:
        urls.append(t.url)
    for t in config.generic_targets:
        if t.host:
            literals.append(t.host)
    for u in urls:
        host = urlparse(u).hostname
        if host:
            literals.append(host)
    # Also redact any secret env var values currently loaded in process env
    env_names: list[str] = []
    if config.unifi:
        env_names.append(config.unifi.api_key_env)
    if config.headscale:
        env_names.append(config.headscale.api_key_env)
    for t in config.proxmox_targets:
        env_names.extend([t.token_id_env, t.token_secret_env])
    for t in config.idrac_targets:
        env_names.extend([t.username_env, t.password_env])
    for t in config.remote_nodes:
        env_names.append(t.token_env)
        if t.maintenance_token_env:
            env_names.append(t.maintenance_token_env)
    for name in env_names:
        val = os.environ.get(name, "").strip()
        if len(val) >= 6:
            literals.append(val)
    return [x for x in dict.fromkeys(literals) if x]


def run_datacenter_cleanup(
    config: ClawOpsConfig,
    *,
    actions: list[str] | tuple[str, ...] = DEFAULT_CLEANUP_ACTIONS,
    apply: bool = False,
    approved: bool = False,
    max_age_days: int = 7,
    wan_state: str = WanState.UNKNOWN.value,
    ups_on_battery: bool | None = None,
    cluster_quorate: bool | None = None,
    proxmox_summary: dict[str, Any] | None = None,
    use_llm_gate: bool = False,
    record_dir: Path | None = None,
    anonymize_hosts: bool = True,
    local_run_fn: Callable[[list[str]], tuple[int, str]] | None = None,
    remote_client: httpx.Client | None = None,
) -> DatacenterCleanupReport:
    """Execute staged datacenter cleanup (dry-run by default) and optionally write a scrubbed demo bundle."""
    clean_actions = validate_cleanup_actions(actions)
    started = datetime.now(timezone.utc).isoformat()
    timeline: list[dict[str, Any]] = []

    def log_event(stage: str, target: str, status: str, detail: str, **extra: Any) -> None:
        ev = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "stage": stage,
            "target": target,
            "status": status,
            "detail": redact_text(detail)[0],
            **extra,
        }
        timeline.append(ev)

    # 1. USB UPS detection on local host (unprivileged sysfs)
    local_ups = [u.to_public_dict() for u in scan_sysfs_usb_ups(host=config.workstation.name)]
    if local_ups:
        log_event("ups_discovery", config.workstation.name, "detected", f"USB UPS detected via sysfs ({len(local_ups)})")

    # 2. Pre-flight safety gate
    preflight = evaluate_cleanup_preflight(
        wan_state=wan_state,
        ups_on_battery=ups_on_battery,
        cluster_quorate=cluster_quorate,
        usb_ups_detected=local_ups,
        wan_monitored=config.unifi is not None,
        ups_monitored=config.ups.enabled,
        cluster_monitored=bool(config.proxmox_targets),
    )
    effective_apply = bool(apply and approved and preflight.safe_to_mutate)
    if apply and not approved:
        preflight.blocked_reasons.append("Live --apply refused without explicit --approve.")
    log_event(
        "preflight",
        "datacenter",
        "pass" if (not apply or effective_apply) else "blocked",
        f"mode={'apply' if effective_apply else 'dry_run'} wan={wan_state} ups_battery={ups_on_battery} quorate={cluster_quorate}",
        blocked_reasons=list(preflight.blocked_reasons),
    )

    gate = CommandSafetyGate(config.ollama)
    targets_out: list[TargetCleanupOutcome] = []
    aborted_fleet = False

    # 3. Target A: Local workstation / control node (always canary #1 if enabled)
    if config.workstation.enabled:
        ws_name = config.workstation.name
        ws_mutable = config.is_mutable_allowed(ws_name)
        ws_dry = not (effective_apply and ws_mutable)
        usage_before = shutil.disk_usage("/")
        pct_before = round((usage_before.used / usage_before.total) * 100.0, 1) if usage_before.total else 0.0
        outcome = TargetCleanupOutcome(
            target_name=ws_name,
            target_kind="workstation",
            allowlisted_mutable=ws_mutable,
            dry_run=ws_dry,
            disk_pct_before=pct_before,
        )
        if apply and not ws_mutable:
            outcome.notes.append("Target not in allowlisted_mutable_targets; ran read-only dry-run.")
        for act in clean_actions:
            verdict = _gate_action(
                gate, act, ws_name, max_age_days=max_age_days, dry_run=ws_dry, wan_state=wan_state,
                ups_on_battery=ups_on_battery, use_llm_gate=use_llm_gate,
            )
            if not ws_dry and _needs_human(verdict):
                outcome.actions.append(_blocked_action(act, verdict))
                log_event("cleanup_action", ws_name, "blocked", f"action={act} gate={verdict.verdict}({verdict.stage}) not executed")
                continue
            ok, nbytes, preview, detail = execute_local_cleanup_action(
                act,
                dry_run=ws_dry,
                max_age_days=max_age_days,
                run_fn=local_run_fn,
            )
            status = ("planned" if ws_dry else "applied") if ok else "failed"
            outcome.actions.append(
                ActionOutcome(
                    action=act,
                    dry_run=ws_dry,
                    command_preview=preview,
                    gate_verdict=verdict.verdict,
                    gate_stage=verdict.stage,
                    status=status,
                    reclaimable_bytes=nbytes if ws_dry else 0,
                    reclaimed_bytes=0 if ws_dry else nbytes,
                    detail=detail,
                )
            )
            log_event(
                "cleanup_action",
                ws_name,
                status,
                f"action={act} dry_run={ws_dry} gate={verdict.verdict}({verdict.stage}) bytes={nbytes}",
            )
            if not ok and not ws_dry:
                outcome.healthy_after = False
                outcome.aborted_remaining = True
                aborted_fleet = True
                break
        usage_after = shutil.disk_usage("/")
        outcome.disk_pct_after = round((usage_after.used / usage_after.total) * 100.0, 1) if usage_after.total else 0.0
        targets_out.append(outcome)

    # 4. Target B: Remote clawops-node edge servers (canary-first, one-by-one)
    for node in config.remote_nodes:
        if aborted_fleet:
            targets_out.append(
                TargetCleanupOutcome(
                    target_name=node.name,
                    target_kind="remote_node",
                    allowlisted_mutable=config.is_mutable_allowed(node.name),
                    dry_run=True,
                    notes=["Skipped because canary target failed health check."],
                )
            )
            log_event("cleanup_target", node.name, "skipped", "aborted after previous canary failure")
            continue
        node_mutable = config.is_mutable_allowed(node.name)
        node_dry = not (effective_apply and node_mutable)
        outcome = _cleanup_remote_node(
            node_name=node.name,
            url=node.url,
            token=os.environ.get(node.token_env, "").strip(),
            maintenance_token_env=node.maintenance_token_env,
            actions=clean_actions,
            dry_run=node_dry,
            max_age_days=max_age_days,
            allowlisted_mutable=node_mutable,
            gate=gate,
            use_llm_gate=use_llm_gate,
            wan_state=wan_state,
            ups_on_battery=ups_on_battery,
            client=remote_client,
            verify_tls=node.verify_tls,
        )
        if apply and not node_mutable:
            outcome.notes.append("Target not in allowlisted_mutable_targets; ran read-only dry-run.")
        for ups in outcome.notes:
            if ups.startswith("usb_ups:"):
                preflight.usb_ups_detected.append({"host": node.name, "detail": ups})
        log_event(
            "cleanup_target",
            node.name,
            "ok" if outcome.healthy_after else "degraded",
            f"dry_run={node_dry} before={outcome.disk_pct_before}% after={outcome.disk_pct_after}%",
        )
        if not outcome.healthy_after and not node_dry:
            outcome.aborted_remaining = True
            aborted_fleet = True
        targets_out.append(outcome)

    # 5. Target C: Proxmox cluster read-only hygiene inventory (nodes + stopped guests + templates)
    if proxmox_summary:
        nodes_list = proxmox_summary.get("nodes", [])
        guests_list = proxmox_summary.get("guests", [])
        stopped_guests = [g for g in guests_list if g.get("status") != "running"]
        running_guests = [g for g in guests_list if g.get("status") == "running"]
        pve_outcome = TargetCleanupOutcome(
            target_name=f"proxmox-cluster:{proxmox_summary.get('cluster_name') or 'standalone'}",
            target_kind="proxmox_audit",
            allowlisted_mutable=False,
            dry_run=True,
            notes=[
                f"Cluster nodes online: {sum(1 for n in nodes_list if n.get('online'))}/{len(nodes_list)}",
                f"Running guests: {len(running_guests)} | Stopped guests (review for cleanup/archival): {len(stopped_guests)}",
                "Read-only audit only: Proxmox VMs/LXCs are never deleted automatically; deploy clawops-node inside allowlisted guests for in-guest cache/journal cleanup.",
            ],
        )
        log_event(
            "proxmox_audit",
            pve_outcome.target_name,
            "audited",
            f"nodes={len(nodes_list)} running={len(running_guests)} stopped={len(stopped_guests)}",
        )
        targets_out.append(pve_outcome)

    total_reclaimable = sum(a.reclaimable_bytes for t in targets_out for a in t.actions)
    total_reclaimed = sum(a.reclaimed_bytes for t in targets_out for a in t.actions)
    finished = datetime.now(timezone.utc).isoformat()

    report = DatacenterCleanupReport(
        started_at=started,
        finished_at=finished,
        mode="apply" if effective_apply else "dry_run",
        approved=approved,
        preflight=preflight,
        targets=targets_out,
        total_reclaimable_bytes=total_reclaimable,
        total_reclaimed_bytes=total_reclaimed,
        timeline=timeline,
    )

    if record_dir is not None:
        record_bundle(config, report, record_dir, anonymize_hosts=anonymize_hosts)

    return report


def record_bundle(
    config: ClawOpsConfig, report: DatacenterCleanupReport, record_dir: Path, *, anonymize_hosts: bool = True
) -> None:
    """Write the scrubbed bundle for a finished run and mark the report as verified."""
    write_scrubbed_demo_bundle(
        report,
        record_dir,
        extra_literals=_collect_sensitive_literals(config),
        alias_map=_build_host_alias_map(report) if anonymize_hosts else {},
    )
    report.bundle_dir = str(record_dir)
    report.verified_clean = True


def _gate_commands(action: str, *, max_age_days: int, dry_run: bool) -> list[str]:
    """Every command the action may run, in the form the gate judges."""
    if action == "journal_vacuum":
        return ["journalctl --disk-usage"] if dry_run else [f"journalctl --vacuum-time={max_age_days}d"]
    if action == "pkg_cache":
        return ["df -h /var/cache"] if dry_run else ["dnf clean all", "apt-get clean", "apk cache clean"]
    if action == "tmp_prune":
        return ["df -h /tmp"] if dry_run else [f"find /tmp /var/tmp -maxdepth 1 -type f -mtime +{max_age_days} -delete"]
    if dry_run:
        return ["docker system df"]
    return ["docker image prune -f", f"docker builder prune -f --filter=until={max_age_days * 24}h"]


def _gate_action(
    gate: CommandSafetyGate,
    action: str,
    target: str,
    *,
    max_age_days: int,
    dry_run: bool,
    wan_state: str,
    ups_on_battery: bool | None,
    use_llm_gate: bool,
) -> GatekeeperVerdict:
    """The first verdict that is not `safe`, or the last one when every command is safe."""
    for command in _gate_commands(action, max_age_days=max_age_days, dry_run=dry_run):
        verdict = gate.evaluate(
            command,
            f"datacenter cleanup ({action}) on {target}",
            wan_primary_healthy=wan_state not in (*_BACKUP_WAN_STATES, WanState.DEGRADED.value),
            ups_on_battery=bool(ups_on_battery),
            enable_llm=use_llm_gate,
        )
        if _needs_human(verdict):
            break
    return verdict


def _needs_human(verdict: GatekeeperVerdict) -> bool:
    return verdict.verdict != "safe" or verdict.requires_human_approval


def _blocked_action(action: str, verdict: GatekeeperVerdict) -> ActionOutcome:
    return ActionOutcome(
        action=action,
        dry_run=False,
        command_preview=verdict.command,
        gate_verdict=verdict.verdict,
        gate_stage=verdict.stage,
        status="blocked",
        detail=redact_text(f"not executed: {verdict.reason}")[0],
    )


def _cleanup_remote_node(
    *,
    node_name: str,
    url: str,
    token: str,
    actions: list[str],
    dry_run: bool,
    max_age_days: int,
    allowlisted_mutable: bool,
    gate: CommandSafetyGate,
    use_llm_gate: bool = False,
    wan_state: str = WanState.UNKNOWN.value,
    ups_on_battery: bool | None = None,
    client: httpx.Client | None = None,
    maintenance_token_env: str = "",
    verify_tls: bool = True,
) -> TargetCleanupOutcome:
    outcome = TargetCleanupOutcome(
        target_name=node_name,
        target_kind="remote_node",
        allowlisted_mutable=allowlisted_mutable,
        dry_run=dry_run,
    )
    if not token:
        outcome.healthy_after = False
        outcome.notes.append("Missing Bearer token env var for remote clawops-node.")
        return outcome
    # The polling token stays read-only: a node with a separate maintenance token gets that one, and only on the POST.
    maint_token = os.environ.get(maintenance_token_env, "").strip() if maintenance_token_env else token
    if not maint_token:
        outcome.healthy_after = False
        outcome.notes.append(f"Missing maintenance token: set {maintenance_token_env}. Nothing was sent to the node.")
        return outcome

    # The gate decides before anything is sent: a live action it does not call safe never reaches the node.
    verdicts = {
        act: _gate_action(
            gate, act, node_name, max_age_days=max_age_days, dry_run=dry_run, wan_state=wan_state,
            ups_on_battery=ups_on_battery, use_llm_gate=use_llm_gate,
        )
        for act in actions
    }
    if not dry_run:
        outcome.actions.extend(_blocked_action(a, v) for a, v in verdicts.items() if _needs_human(v))
        actions = [a for a in actions if not _needs_human(verdicts[a])]
        if not actions:
            outcome.notes.append("Every live action was blocked by the command gate; nothing was sent to the node.")
            return outcome
    hdrs = {"Authorization": f"Bearer {token}"}
    owns = client is None
    http = client or httpx.Client(
        base_url=url.rstrip("/"),
        headers=hdrs,
        verify=verify_tls,
        timeout=30.0,
        follow_redirects=False,
        trust_env=False,
    )
    try:
        r_h = http.get("/v1/health", headers=hdrs)
        if r_h.status_code != 200:
            outcome.healthy_after = False
            outcome.notes.append(f"Pre-cleanup /v1/health returned HTTP {r_h.status_code}")
            return outcome
        hdata = r_h.json()
        outcome.disk_pct_before = hdata.get("disk_root_pct")
        was_ok = hdata.get("status") == "ok"
        for u in hdata.get("usb_ups_devices", []) or []:
            if isinstance(u, dict):
                outcome.notes.append(f"usb_ups:{u.get('vendor_name', '')} {u.get('product', '')}".strip())

        r_c = http.post(
            "/v1/maintenance/cleanup",
            headers={"Authorization": f"Bearer {maint_token}"},
            json={"actions": actions, "dry_run": dry_run, "max_age_days": max_age_days},
        )
        if r_c.status_code != 200:
            outcome.healthy_after = False
            hint = ""
            if r_c.status_code == 401:
                hint = (f": the node rejected the maintenance token in {maintenance_token_env}" if maintenance_token_env else
                        ": the node has a separate maintenance token; name its variable in maintenance_token_env")
            outcome.notes.append(f"/v1/maintenance/cleanup returned HTTP {r_c.status_code}{hint}")
            return outcome
        cdata = r_c.json()
        outcome.disk_pct_after = cdata.get("disk_root_pct_after", outcome.disk_pct_before)
        for item in cdata.get("results", []):
            act = str(item.get("action", ""))
            v = verdicts.get(act)
            if v is None or act not in actions:
                outcome.healthy_after = False
                outcome.notes.append("Node reported an action that was not requested.")
                continue
            outcome.actions.append(
                ActionOutcome(
                    action=act,
                    dry_run=bool(item.get("dry_run", dry_run)),
                    command_preview=str(item.get("command_preview", "")),
                    gate_verdict=v.verdict,
                    gate_stage=v.stage,
                    status=str(item.get("status", "planned")),
                    reclaimable_bytes=int(item.get("reclaimable_bytes", 0)),
                    reclaimed_bytes=int(item.get("reclaimed_bytes", 0)),
                    detail=redact_text(str(item.get("detail", "")))[0],
                )
            )
            if item.get("status") == "failed":
                outcome.healthy_after = False

        # Post-step canary health check
        r_post = http.get("/v1/health", headers=hdrs)
        if r_post.status_code != 200:
            outcome.healthy_after = False
            outcome.notes.append("Post-cleanup /v1/health check failed.")
        else:
            post = r_post.json()
            before, after = outcome.disk_pct_before, post.get("disk_root_pct")
            if after is not None:
                outcome.disk_pct_after = after
            # Judged against the state before: a full disk that got emptier is a success even if it is still "degraded".
            if post.get("status") != "ok" and (was_ok or before is None or after is None or after > before):
                outcome.healthy_after = False
                outcome.notes.append("Post-cleanup /v1/health is worse than before the cleanup.")
    except (httpx.HTTPError, ValueError, TypeError, AttributeError) as exc:
        outcome.healthy_after = False
        outcome.notes.append(f"Remote node cleanup error: {type(exc).__name__}")
    finally:
        if owns:
            http.close()
    return outcome


def _build_host_alias_map(report: DatacenterCleanupReport) -> dict[str, str]:
    aliases: dict[str, str] = {}
    idx = 1
    for t in report.targets:
        if t.target_name not in aliases:
            aliases[t.target_name] = f"{t.target_kind}-{idx:02d}"
            idx += 1
    return aliases


def _apply_aliases(text: str, alias_map: dict[str, str]) -> str:
    out = text
    for raw, alias in sorted(alias_map.items(), key=lambda kv: len(kv[0]), reverse=True):
        if raw:
            out = out.replace(raw, alias)
    return out


def _known(value: bool | None) -> str:
    return "unknown" if value is None else str(value)


def render_cleanup_markdown(report: DatacenterCleanupReport) -> str:
    """Render a clean, human-readable Markdown report suitable for demo overlays/submissions."""
    lines = [
        "# ClawCenterOPS — Datacenter Cleanup Report",
        "",
        f"- **Mode:** `{report.mode}` (approved=`{report.approved}`)",
        f"- **Window:** `{report.started_at}` → `{report.finished_at}`",
        f"- **Pre-flight Gates:** Dual-WAN=`{report.preflight.wan_state}` | UPS on battery=`{_known(report.preflight.ups_on_battery)}` | Cluster quorum=`{_known(report.preflight.cluster_quorate)}` | Safe to mutate=`{report.preflight.safe_to_mutate}`",
        f"- **Total Reclaimable (dry-run):** `{round(report.total_reclaimable_bytes / (1024 * 1024), 2)} MiB`",
        f"- **Total Reclaimed (applied):** `{round(report.total_reclaimed_bytes / (1024 * 1024), 2)} MiB`",
    ]
    if report.preflight.usb_ups_detected:
        lines.append(f"- **USB UPS Hardware Detected:** `{len(report.preflight.usb_ups_detected)}`")
    if report.preflight.blocked_reasons:
        lines.append("")
        lines.append("## Safety Gate Notices")
        for r in report.preflight.blocked_reasons:
            lines.append(f"- {r}")

    lines.append("")
    lines.append("## Per-Target Results")
    lines.append("")
    lines.append("| Target | Kind | Mode | Disk Before | Disk After | Action | Gate Verdict | Status | Reclaimable / Freed |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for t in report.targets:
        before = f"{t.disk_pct_before}%" if t.disk_pct_before is not None else "n/a"
        after = f"{t.disk_pct_after}%" if t.disk_pct_after is not None else "n/a"
        mode_lbl = "dry-run" if t.dry_run else "apply"
        if not t.actions:
            note_txt = "; ".join(t.notes) if t.notes else "audit only"
            lines.append(f"| `{t.target_name}` | `{t.target_kind}` | `{mode_lbl}` | {before} | {after} | *(audit)* | `safe` | `audited` | {note_txt} |")
            continue
        for a in t.actions:
            mb = round((a.reclaimed_bytes if not a.dry_run else a.reclaimable_bytes) / (1024 * 1024), 2)
            lines.append(
                f"| `{t.target_name}` | `{t.target_kind}` | `{mode_lbl}` | {before} | {after} | `{a.action}` | `{a.gate_verdict}` ({a.gate_stage}) | `{a.status}` | `{mb} MiB` |"
            )

    lines.append("")
    lines.append("*All logs and reports in this bundle were automatically scrubbed (addresses, MACs, labelled serials, hostnames, secrets) and passed the privacy leak check.*")
    lines.append("")
    return "\n".join(lines)


def write_scrubbed_demo_bundle(
    report: DatacenterCleanupReport,
    record_dir: Path,
    *,
    extra_literals: list[str] | None = None,
    alias_map: dict[str, str] | None = None,
) -> tuple[Path, Path]:
    """Write `cleanup-timeline.jsonl` + `cleanup-report.md`, scrubbed and verified (see the module docstring for what is covered)."""
    record_dir.mkdir(parents=True, exist_ok=True)
    aliases = alias_map or {}
    lits = list(extra_literals or [])

    red_cfg = RedactionConfig(custom_literals=lits)

    # 1. Build scrubbed JSONL timeline
    jsonl_lines: list[str] = []
    for ev in report.timeline:
        raw_line = json.dumps(ev, sort_keys=True)
        aliased = _apply_aliases(raw_line, aliases)
        scrubbed, _ = redact_text(aliased, red_cfg)
        jsonl_lines.append(_redact_for_export(scrubbed))
    jsonl_text = "\n".join(jsonl_lines) + ("\n" if jsonl_lines else "")

    # 2. Build scrubbed Markdown report
    raw_md = render_cleanup_markdown(report)
    aliased_md = _apply_aliases(raw_md, aliases)
    scrubbed_md = _redact_for_export(redact_text(aliased_md, red_cfg)[0])

    # 3. Mandatory verification BEFORE committing files to disk
    leaks_jsonl = verify_scrubbed_text(jsonl_text)
    leaks_md = verify_scrubbed_text(scrubbed_md)
    if leaks_jsonl or leaks_md:
        raise PrivacyLeakError(
            "Refusing to export demo bundle — privacy leak check flagged: "
            + ", ".join([*(f"timeline:{x}" for x in leaks_jsonl), *(f"report:{x}" for x in leaks_md)])
        )

    timeline_path = record_dir / "cleanup-timeline.jsonl"
    report_path = record_dir / "cleanup-report.md"
    timeline_path.write_text(jsonl_text, encoding="utf-8")
    report_path.write_text(scrubbed_md, encoding="utf-8")
    try:
        os.chmod(timeline_path, 0o600)
        os.chmod(report_path, 0o600)
    except OSError:
        pass
    return timeline_path, report_path
