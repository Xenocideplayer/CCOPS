"""Click CLI entrypoint for ClawOps."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import click
from rich.console import Console

from clawops import __version__
from clawops.adapters.proxmox import ProxmoxAdapter
from clawops.adapters.unifi import UnifiAdapter
from clawops.collector import CollectorEngine
from clawops.config import ClawOpsConfig, load_config
from clawops.gatekeeper import CommandSafetyGate
from clawops.state_machine import UpdateStateMachine
from clawops.store import StateStore
from clawops.tui import render_dashboard, run_tui
from clawops.updater import AtomicSelfUpdater


def _build_store(config: ClawOpsConfig) -> StateStore:
    return StateStore(
        data_dir=config.storage.data_dir,
        retention_days=config.storage.retention_days,
        max_jsonl_bytes=config.storage.max_jsonl_bytes,
        max_jsonl_backups=config.storage.max_jsonl_backups,
    )


@click.group()
@click.version_option(version=__version__)
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=False, path_type=Path),
    default=None,
    help="Path to clawops YAML config (defaults to mock/hybrid Mini-Homelab config).",
)
@click.pass_context
def main(ctx: click.Context, config_path: Path | None) -> None:
    """ClawOps — Autonomous Homelab & Workstation Supervisor."""
    ctx.ensure_object(dict)
    ctx.obj["config"] = load_config(config_path)


@main.command()
@click.option("--once", is_flag=True, help="Run a single Tier-0 poll cycle and exit.")
@click.option("--no-llm", is_flag=True, help="Use deterministic fallback instead of Ollama Tier-1.")
@click.option("--interval", type=int, default=None, help="Override poll interval seconds.")
@click.pass_context
def collect(ctx: click.Context, once: bool, no_llm: bool, interval: int | None) -> None:
    """Run the lightweight Tier-0 telemetry collector daemon."""
    config: ClawOpsConfig = ctx.obj["config"]
    store = _build_store(config)
    engine = CollectorEngine(config, store)
    poll_s = interval or config.poll_interval_seconds

    while True:
        report = engine.poll_once(enable_llm_triage=not no_llm)
        click.echo(
            f"[clawops] polled {len(report.snapshots)} targets | "
            f"incidents={report.incidents_created} | "
            f"injections={report.injections_detected} | "
            f"llm_calls={report.llm_calls_made}"
        )
        store.prune_old_records()
        if once:
            break
        time.sleep(poll_s)


@main.command()
@click.option("--json", "as_json", is_flag=True, help="Output structured JSON.")
@click.option("--poll/--no-poll", default=True, help="Run a fresh poll before printing status.")
@click.pass_context
def status(ctx: click.Context, as_json: bool, poll: bool) -> None:
    """Display current fleet, Dual-WAN, incident, and deployment status."""
    config: ClawOpsConfig = ctx.obj["config"]
    store = _build_store(config)
    if poll:
        CollectorEngine(config, store).poll_once(enable_llm_triage=False)

    if as_json:
        payload = {
            "mode": config.mode,
            "snapshots": store.latest_snapshots(),
            "incidents": store.recent_incidents(limit=10),
            "deployments": store.recent_deployments(limit=10),
        }
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return

    Console().print(render_dashboard(config, store))


@main.command()
@click.option("--once", is_flag=True, help="Render a single dashboard frame and exit.")
@click.option("--refresh", type=float, default=5.0, help="Refresh interval in seconds.")
@click.option("--no-llm", is_flag=True, help="Disable Tier-1 Ollama calls.")
@click.pass_context
def tui(ctx: click.Context, once: bool, refresh: float, no_llm: bool) -> None:
    """Launch the live Rich operator TUI dashboard."""
    config: ClawOpsConfig = ctx.obj["config"]
    store = _build_store(config)
    run_tui(
        config,
        store,
        once=once,
        refresh_seconds=refresh,
        enable_llm_triage=not no_llm,
    )


@main.command("update-canary")
@click.option("--target", default="canary-app", show_default=True, help="Allowlisted target ID.")
@click.option("--version", "to_version", required=True, help="Version to deploy (e.g. v1 or v2).")
@click.option("--verify-seconds", type=float, default=None, help="Health verify wait seconds.")
@click.pass_context
def update_canary(
    ctx: click.Context, target: str, to_version: str, verify_seconds: float | None
) -> None:
    """Run a Dual-WAN-gated canary update with automatic rollback on failure."""
    config: ClawOpsConfig = ctx.obj["config"]
    store = _build_store(config)
    if not config.proxmox_targets:
        raise click.ClickException("No proxmox_targets configured.")

    pve = ProxmoxAdapter(config.proxmox_targets[0], config)
    unifi = UnifiAdapter(config.unifi) if config.unifi else None
    sm = UpdateStateMachine(config, store, proxmox=pve, unifi=unifi)
    outcome = sm.execute_canary_update(
        target_id=target,
        to_version=to_version,
        verify_seconds=verify_seconds,
    )
    click.echo(outcome.model_dump_json(indent=2))
    if outcome.final_phase.value in ("REFUSED",):
        sys.exit(2)


@main.command("rollback-canary")
@click.option("--target", default="canary-app", show_default=True)
@click.option("--snapshot-id", default=None)
@click.pass_context
def rollback_canary(ctx: click.Context, target: str, snapshot_id: str | None) -> None:
    """Manually trigger rollback of an allowlisted canary target."""
    config: ClawOpsConfig = ctx.obj["config"]
    if not config.proxmox_targets:
        raise click.ClickException("No proxmox_targets configured.")
    pve = ProxmoxAdapter(config.proxmox_targets[0], config)
    res = pve.rollback_canary(snapshot_id=snapshot_id, mutable_target_id=target)
    click.echo(json.dumps(res, indent=2))


@main.command("self-update")
@click.option("--repo-url", default=None, help="Git repository URL or local path.")
@click.option("--branch", default=None, help="Git branch to track.")
@click.option("--dry-run", is_flag=True, help="Check remote revision without swapping.")
@click.pass_context
def self_update(
    ctx: click.Context, repo_url: str | None, branch: str | None, dry_run: bool
) -> None:
    """Atomically update ClawOps in place with policy lint and auto-rollback."""
    config: ClawOpsConfig = ctx.obj["config"]
    store = _build_store(config)
    unifi = UnifiAdapter(config.unifi) if config.unifi else None
    updater = AtomicSelfUpdater(
        config=config.self_update,
        store=store,
        wan_state_fn=unifi.current_wan_state if unifi else None,
    )
    result = updater.apply_update(repo_url=repo_url, branch=branch, dry_run=dry_run)
    click.echo(
        json.dumps(
            {
                "status": result.status,
                "previous_revision": result.previous_revision,
                "target_revision": result.target_revision,
                "active_revision": result.active_revision,
                "reason": result.reason,
                "timeline": result.timeline,
            },
            indent=2,
        )
    )
    if result.status in ("failed", "rolled_back"):
        sys.exit(1)


@main.command()
@click.argument("command_text")
@click.option("--scope", required=True, help="Declared task scope for the 3-way command judge.")
@click.option("--allow-target", "allowed_targets", multiple=True, help="Allowlisted target/unit name.")
@click.option("--wan2", is_flag=True, help="Simulate backup WAN2 failover active.")
@click.option("--ups-battery", is_flag=True, help="Simulate UPS on-battery state.")
@click.option("--no-llm", is_flag=True, help="Deterministic pre-filter + fail-closed only.")
@click.pass_context
def gate(
    ctx: click.Context,
    command_text: str,
    scope: str,
    allowed_targets: tuple[str, ...],
    wan2: bool,
    ups_battery: bool,
    no_llm: bool,
) -> None:
    """Evaluate a proposed command with the 3-way Auto-Mode Gatekeeper (safe/dangerous/out_of_scope)."""
    config: ClawOpsConfig = ctx.obj["config"]
    verdict = CommandSafetyGate(config.ollama).evaluate(
        command_text,
        scope=scope,
        allowed_targets=list(allowed_targets) or None,
        wan_primary_healthy=not wan2,
        ups_on_battery=ups_battery,
        enable_llm=not no_llm,
    )
    click.echo(verdict.model_dump_json(indent=2))
    if verdict.verdict != "safe":
        sys.exit(2)


@main.command()
@click.option("--policy", type=click.Path(path_type=Path), default=Path("openshell/policy.yaml"))
@click.pass_context
def doctor(ctx: click.Context, policy: Path) -> None:
    """Verify local runtime prerequisites, OpenShell policy lint, and SQLite WAL store."""
    config: ClawOpsConfig = ctx.obj["config"]
    checks: list[tuple[str, bool, str]] = []

    # 1. SQLite WAL store
    try:
        store = _build_store(config)
        checks.append(("sqlite_wal_store", True, str(store.db_path)))
    except Exception as exc:
        checks.append(("sqlite_wal_store", False, str(exc)))

    # 2. Podman
    podman_bin = shutil.which("podman")
    checks.append(("podman", bool(podman_bin), podman_bin or "not found"))

    # 3. OpenShell CLI + policy lint
    os_bin = shutil.which("openshell")
    if os_bin and policy.exists():
        proc = subprocess.run(
            [os_bin, "policy", "lint", str(policy)],
            capture_output=True,
            text=True,
            check=False,
        )
        ok = proc.returncode == 0
        msg = (proc.stdout or proc.stderr).strip().splitlines()[0] if (proc.stdout or proc.stderr) else ""
        checks.append(("openshell_policy_lint", ok, msg))
    else:
        checks.append(
            (
                "openshell_policy_lint",
                False,
                f"openshell={os_bin or 'missing'} policy_exists={policy.exists()}",
            )
        )

    # 4. Ollama binary
    ollama_bin = shutil.which("ollama")
    checks.append(("ollama", bool(ollama_bin), ollama_bin or "not found"))

    all_ok = True
    for name, ok, detail in checks:
        mark = "OK" if ok else "FAIL"
        click.echo(f"[{mark}] {name}: {detail}")
        if not ok:
            all_ok = False
    if not all_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
