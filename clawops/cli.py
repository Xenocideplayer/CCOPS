"""Click CLI entrypoint for ClawOps."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from clawops import __version__
from clawops.adapters.proxmox import ProxmoxAdapter
from clawops.adapters.unifi import UnifiAdapter
from clawops.collector import CollectorEngine
from clawops.config import DEFAULT_CONFIG_PATH, ClawOpsConfig, ConfigMissingError, load_config
from clawops.gatekeeper import CommandSafetyGate
from clawops.state_machine import UpdateStateMachine
from clawops.store import StateStore
from clawops.tui import (
    HELP, Fleet, answer, discord_preview, recent_decisions, render_dashboard, run_tui,
)
from clawops.updater import AtomicSelfUpdater


def _load_or_explain(path: Path | None) -> ClawOpsConfig:
    try:
        return load_config(path)
    except ConfigMissingError as exc:
        raise click.ClickException(str(exc)) from exc


def _build_store(config: ClawOpsConfig) -> StateStore:
    return StateStore(
        data_dir=config.storage.data_dir,
        retention_days=config.storage.retention_days,
        max_jsonl_bytes=config.storage.max_jsonl_bytes,
        max_jsonl_backups=config.storage.max_jsonl_backups,
    )


class _Obj(dict):
    """Command context. Asking for a config that could not be loaded stops with the explanation."""

    def __missing__(self, key):
        if key == "config" and "config_error" in self:
            raise click.ClickException(self["config_error"])
        raise KeyError(key)


@click.group()
@click.version_option(version=__version__)
@click.option(
    "--config",
    "config_path",
    type=click.Path(exists=False, path_type=Path),
    default=None,
    help="Path to clawops YAML config. Default: $CLAWOPS_CONFIG, then config/clawops.local.yaml (create it with `clawops setup`).",
)
@click.pass_context
def main(ctx: click.Context, config_path: Path | None) -> None:
    """ClawOps — Autonomous Homelab & Workstation Supervisor."""
    ctx.obj = _Obj()
    ctx.obj["config_path"] = config_path
    if ctx.invoked_subcommand in ("chat", "sandbox-feed", "sandbox-query", "gui", "discover", "setup"):
        # The offline demo must not even read a host config or its credentials.
        return
    try:
        ctx.obj["config"] = load_config(config_path)
    except ConfigMissingError as exc:
        # Do not fail yet: `clawops doctor --help` must work before any config exists, and doctor reports this as a
        # failed check. Any command that actually needs the config raises this when it asks for it (see _Obj).
        ctx.obj["config_error"] = str(exc)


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
            "decisions": recent_decisions(store),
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



# Demo and simulation helpers live in clawops.demo. Live code never imports that package at module level;
# these thin wrappers import it only when a demo or sandbox command actually runs.
def _demo_id(n: int) -> str:
    from clawops.demo.data import demo_id
    return demo_id(n)


def _sample_rows(backup: bool, battery: bool, disk: bool, missing: bool) -> list[dict]:
    from clawops.demo.data import sample_rows
    return sample_rows(backup, battery, disk, missing)


def _demo_readings(store: StateStore, backup: bool, battery: bool, disk: bool, missing: bool = False) -> None:
    from clawops.demo.data import demo_readings
    demo_readings(store, backup, battery, disk, missing)


def _sample_config(directory: Path) -> ClawOpsConfig:
    from clawops.demo.data import sample_config
    return sample_config(directory)


def _feed_file() -> Path:
    from clawops.demo.sandbox import feed_file
    return feed_file()


def _simulate_card(config: ClawOpsConfig, store: StateStore, fleet: Fleet, line: str) -> dict:
    from clawops.demo.data import simulate_card
    return simulate_card(config, store, fleet, line)


def _lazy_sandbox(name: str, help_text: str) -> None:
    """Register a sandbox command that imports the demo package only when it runs."""
    @main.command(name, help=help_text, add_help_option=False,
                  context_settings={"ignore_unknown_options": True, "allow_extra_args": True})
    @click.pass_context
    def _run(ctx: click.Context) -> None:
        from clawops.demo import sandbox
        getattr(sandbox, name.replace("-", "_")).main(
            args=list(ctx.args), prog_name=f"clawops {name}", standalone_mode=False)


_lazy_sandbox("sandbox-feed", "Operator only. Publish synthetic readings every 15 seconds until stopped. (demo only)")
_lazy_sandbox("sandbox-query", "Return a single synthetic OpenClaw preview without opening a host store. (demo only)")




def _chat_session(
    config: ClawOpsConfig, request: str, as_json: bool, card: bool, *, demo: bool = False,
) -> None:
    store = _build_store(config)
    backup = battery = disk = missing = False
    if demo:
        store.record_action("operator", "gate", "dangerous", {"stage": "fail_closed"})
        store.record_action(_demo_id(1), "canary_update", "deferred", {})
        store.record_action(_demo_id(1), "canary_rollback", "restored", {})
        store.record_deployment(_demo_id(1), "v1", "v2", "rolled_back", "Check failed, v1 restored")
        _demo_readings(store, backup, battery, disk, missing)
        refreshed = time.monotonic()

    interactive = not request
    console = Console()
    fleet = Fleet.read(config, store)
    if interactive:
        console.print(render_dashboard(config, store, fleet=fleet, demo=demo))
        click.echo(HELP)
        if demo:
            click.echo("Demo · wan, ups, disk, missing and scope toggle faults · card previews a review")

    while True:
        if interactive:
            try:
                request = click.prompt("ops", prompt_suffix=" › ", type=str)
            except click.Abort:
                return
            line = request.strip().lower()
            if line in ("exit", "quit"):
                return
            if demo:
                if line == "wan":
                    backup = not backup
                if line == "ups":
                    battery = not battery
                if line == "disk":
                    disk = not disk
                if line == "missing":
                    missing = not missing
                if line == "scope":
                    last = answer(config, store, fleet, "review").get("verdict")
                    outcome = "dangerous" if last == "out_of_scope" else "out_of_scope"
                    stage = "fail_closed" if outcome == "dangerous" else "deterministic_prefilter"
                    store.record_action("operator", "gate", outcome, {"stage": stage})
                    request = "review"
                toggled = line in ("wan", "ups", "disk", "missing")
                if toggled or time.monotonic() - refreshed >= config.poll_interval_seconds:
                    _demo_readings(store, backup, battery, disk, missing)
                    refreshed = time.monotonic()
                if toggled:
                    line = "status"
            previous = [row["target_id"] for row in fleet.rows]
            fleet = Fleet.read(config, store)
            if previous != [row["target_id"] for row in fleet.rows]:
                click.echo("Fleet changed. Check the new numbers and repeat your request.")
                line = "status"
            if line == "status":
                console.print(render_dashboard(config, store, fleet=fleet, demo=demo))
                continue
        try:
            command = request.strip().lower()
            simulate = demo and command in ("card", "card approve", "card deny")
            if simulate:
                result = _simulate_card(config, store, fleet, command)
            else:
                result = answer(config, store, fleet, request)
            if demo:
                result["title"] = "OFFLINE DEMO · " + result["title"]
            if card or as_json:
                click.echo(json.dumps(discord_preview(result) if card else result, indent=2))
            elif simulate:
                embed = discord_preview(result)["embeds"][0]
                console.print(Panel(
                    Text(embed["description"]), title=Text(embed["title"]),
                    subtitle=Text(embed["footer"]["text"]), border_style=f"#{embed['color']:06x}",
                    title_align="left", subtitle_align="left",
                ))
            else:
                console.print(result["title"], style="bold cyan", markup=False)
                for message in result["lines"]:
                    console.print(message, markup=False)
                if details := result.get("details"):
                    for detail in details:
                        console.print(detail, style="cyan", markup=False)
        except ValueError as exc:
            if not interactive:
                raise click.ClickException(str(exc)) from exc
            click.echo(str(exc))
        if not interactive:
            return


@main.command()
@click.argument("words", nargs=-1)
@click.option("--demo", is_flag=True, help="Use eight synthetic nodes in a temporary store.")
@click.option("--json", "as_json", is_flag=True, help="Print structured response data.")
@click.option("--discord-preview", "card", is_flag=True, help="Print an unsent Discord card as JSON.")
@click.pass_context
def chat(ctx: click.Context, words: tuple[str, ...], demo: bool, as_json: bool, card: bool) -> None:
    """Inspect stored readings and preview node ranges. Omit the request for interactive mode."""
    request = " ".join(words).strip()
    if (as_json or card) and not request:
        raise click.UsageError("Provide a request for JSON or Discord output.")
    if as_json and card:
        raise click.UsageError("Choose one output format.")
    if demo:
        with tempfile.TemporaryDirectory() as scratch:
            config = _sample_config(Path(scratch))
            _chat_session(config, request, as_json, card, demo=True)
    else:
        _chat_session(_load_or_explain(ctx.obj["config_path"]), request, as_json, card)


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


def _free_port(host: str, start: int) -> int:
    import socket

    for port in range(start, start + 20):
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as probe:
            if probe.connect_ex((host, port)) != 0:
                return port
    raise click.ClickException(f"No free port between {start} and {start + 19}.")


def _browser_redirect_page(url: str) -> Path:
    """An owner-only HTML file that sends the browser to `url`, so the access token is not in the browser's arguments."""
    import html

    folder = Path(tempfile.mkdtemp(prefix="clawops-gui-"))       # created 0700
    page = folder / "open.html"
    fd = os.open(page, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write('<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer">'
                 f'<meta http-equiv="refresh" content="0;url={html.escape(url)}"><title>ClawCenterOPS</title>'
                 f'<a href="{html.escape(url)}">Open ClawCenterOPS</a>')
    return page


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="Loopback address only.")
@click.option("--port", type=int, default=8765, show_default=True, help="First port to try.")
@click.option("--demo", is_flag=True, help="Offline synthetic fleet. Reads no host config or credentials.")
@click.option("--no-poll", is_flag=True, help="Only read the store. Let `clawops collect` do the polling.")
@click.option("--llm", is_flag=True, help="Allow Tier-1 Ollama triage and the CPU gate judge.")
@click.option("--no-open", is_flag=True, help="Do not open a browser tab.")
@click.option("--no-approvals", is_flag=True, help="Do not let this page approve blocked commands (Discord and the CLI still can).")
@click.pass_context
def gui(ctx: click.Context, host: str, port: int, demo: bool, no_poll: bool, llm: bool, no_open: bool,
        no_approvals: bool) -> None:
    """Open the optional local web dashboard (loopback only; the only change it can make is recording an approval)."""
    import atexit
    import webbrowser

    import uvicorn

    from clawops.gui import ALLOWED_HOSTS, create_app
    from clawops.demo.gui_feed import DemoFeed

    if host.lower() not in {h.strip("[]") for h in ALLOWED_HOSTS}:
        raise click.ClickException("The GUI has no login. Use 127.0.0.1, localhost or ::1 only.")
    if demo:
        config, store, feed, directory = DemoFeed.create()
        atexit.register(shutil.rmtree, directory, True)
    else:
        config = _load_or_explain(ctx.obj["config_path"])
        store, feed = _build_store(config), None
    app = create_app(config, store, demo=feed, poll=not no_poll, llm=llm, approvals=not no_approvals)
    port = _free_port(host, port)
    shown = f"[{host}]" if ":" in host else host
    # The access token rides in the #fragment: it is never sent over the network, and the page itself does not contain
    # it, so another program on this machine cannot just fetch it. Open this exact address. The browser is started on a
    # private file that leads there, because every local account can read a program's arguments.
    url = f"http://{shown}:{port}/#t={app.state.gui.token}"
    click.echo(f"ClawCenterOPS GUI{' (offline demo)' if demo else ''} at {url}  (Ctrl+C to stop)")
    if demo:
        click.echo("Demo approval key is filled in for you. Nothing here can run a command.")
    elif not no_approvals:
        click.echo(f"Approval key (type it in the page to approve or deny a blocked command): {app.state.gui.approval_key}")
    if not no_open:
        page = _browser_redirect_page(url)
        atexit.register(shutil.rmtree, page.parent, True)
        webbrowser.open(page.as_uri())
    uvicorn.run(app, host=host, port=port, log_level="warning")


@main.command()
@click.argument("command_text")
@click.option("--scope", required=True, help="Declared task scope for the 3-way command judge.")
@click.option("--allow-target", "allowed_targets", multiple=True, help="Allowlisted target/unit name.")
@click.option("--wan2", is_flag=True, help="Simulate backup WAN2 failover active.")
@click.option("--ups-battery", is_flag=True, help="Simulate UPS on-battery state.")
@click.option("--no-llm", is_flag=True, help="Deterministic pre-filter + fail-closed only.")
@click.option("--request-approval", is_flag=True, help="If blocked, queue it for a human to approve (GUI, Discord or `clawops approvals`).")
@click.option("--target", "target_id", default="operator", show_default=True, help="Target the command is for (used with --request-approval).")
@click.pass_context
def gate(
    ctx: click.Context,
    command_text: str,
    scope: str,
    allowed_targets: tuple[str, ...],
    wan2: bool,
    ups_battery: bool,
    no_llm: bool,
    request_approval: bool,
    target_id: str,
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
    # Do not persist operator text, scope, allowed targets or model explanations.
    _build_store(config).record_action("operator", "gate", verdict.verdict, {"stage": verdict.stage})
    click.echo(verdict.model_dump_json(indent=2))
    if verdict.verdict != "safe" or verdict.requires_human_approval:
        if request_approval:
            from clawops.approvals import ApprovalError, ApprovalQueue
            try:
                queued = ApprovalQueue(_build_store(config), config).request(
                    command_text, scope, target_id, verdict.verdict, verdict.stage, verdict.reason)
            except ApprovalError as exc:
                raise click.ClickException(f"Could not queue the approval: {exc}") from exc
            click.echo(f"Approval requested: {queued['id']} (expires {int(queued['expires'] - time.time())}s)", err=True)
        sys.exit(2)


@main.command()
@click.option("--policy", type=click.Path(path_type=Path), default=Path("openshell/policy-wan2-lockdown.yaml"),
              show_default=True)
@click.option("--json", "as_json", is_flag=True, help="Machine-readable report.")
@click.option("--offline", is_flag=True, help="Skip the network reachability test.")
@click.pass_context
def doctor(ctx: click.Context, policy: Path, as_json: bool, offline: bool) -> None:
    """Check that this install is ready: config, devices, credentials (names only), tools and reachability."""
    from clawops.doctor import run_checks, summarize

    from clawops.doctor import Check

    source = (str(ctx.obj["config_path"]) if ctx.obj.get("config_path")
              else os.environ.get("CLAWOPS_CONFIG") or str(DEFAULT_CONFIG_PATH))
    source = str(Path(source).expanduser().resolve())      # show exactly which file was read
    config = ctx.obj.get("config")
    if config is None:
        checks = [Check("config", "fail", ctx.obj.get("config_error", "no configuration"),
                        "Run `clawops setup` to detect your devices and create one.")]
    else:
        checks = run_checks(config, config_source=source, policy=policy, reach=not offline)
    if as_json:
        click.echo(json.dumps([c.as_dict() for c in checks]))
    else:
        marks = {"ok": "OK  ", "info": "INFO", "warn": "WARN", "fail": "FAIL"}
        for c in checks:
            click.echo(f"[{marks[c.level]}] {c.name}: {c.detail}")
            if c.fix and c.level in ("warn", "fail"):
                click.echo(f"       fix: {c.fix}")
        click.echo(summarize(checks))
    if any(c.level == "fail" for c in checks):
        sys.exit(1)


@main.command()
@click.option("--actions", default="journal_vacuum,pkg_cache,tmp_prune", help="Comma-separated cleanup actions (journal_vacuum,pkg_cache,tmp_prune,docker_dangling).")
@click.option("--max-age-days", type=int, default=7, help="Retention window in days for journal/tmp pruning (1-90).")
@click.option("--apply", "do_apply", is_flag=True, help="Attempt live cleanup on allowlisted_mutable_targets (default is strictly --dry-run).")
@click.option("--approve", "approved", is_flag=True, help="Explicit human approval required together with --apply.")
@click.option("--record-dir", type=click.Path(path_type=Path), default=None, help="Write a timeline (JSONL) and Markdown report here with IPs, MACs, labelled serials, hostnames, secrets and target names replaced.")
@click.option("--anonymize-hosts/--no-anonymize-hosts", default=True, show_default=True, help="Replace target names with generic aliases in the --record-dir bundle.")
@click.option("--no-llm", is_flag=True, help="Use deterministic Stage-0/1 gatekeeper checks only (no Ollama).")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON summary (NOT anonymized).")
@click.pass_context
def cleanup(
    ctx: click.Context,
    actions: str,
    max_age_days: int,
    do_apply: bool,
    approved: bool,
    record_dir: Path | None,
    anonymize_hosts: bool,
    no_llm: bool,
    as_json: bool,
) -> None:
    """Run staged, fail-closed datacenter cleanup (dry-run by default) and record scrubbed demo logs.

    Only the files written by --record-dir are scrubbed. What this prints, with or without --json, shows real names.
    """
    from dataclasses import asdict
    from clawops.cleanup import record_bundle, run_datacenter_cleanup, validate_cleanup_actions
    from clawops.gateway_discovery import query_proxmox_cluster_topology, resolve_secret

    config: ClawOpsConfig = ctx.obj["config"]
    try:
        action_list = validate_cleanup_actions([a for a in actions.split(",") if a.strip()])
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    # Gather live read-only Dual-WAN, UPS, and Proxmox cluster quorum state for preflight gates
    # A probe that fails leaves its state unknown, which blocks a live run.
    wan_state = "unknown" if config.unifi is not None else "not_configured"
    ups_on_battery: bool | None = None
    cluster_quorate: bool | None = None
    pve_summary: dict | None = None

    if config.unifi is not None:
        try:
            key_env = config.unifi.api_key_env
            saved_key = resolve_secret(key_env)
            prev_val = os.environ.get(key_env)
            if saved_key and not prev_val:
                os.environ[key_env] = saved_key
            try:
                snap = UnifiAdapter(config.unifi).poll()
                wan_state = str(snap.metrics.get("wan_state") or "unknown")
            finally:
                if saved_key and not prev_val:
                    os.environ.pop(key_env, None)
        except Exception:
            pass
    if config.ups.enabled:
        try:
            from clawops.adapters.base import HealthStatus
            from clawops.adapters.storage_power import UpsAdapter
            ups_snap = UpsAdapter(config.ups).poll()
            if ups_snap.metrics.get("on_battery") or ups_snap.metrics.get("low_battery"):
                ups_on_battery = True
            elif ups_snap.status != HealthStatus.UNKNOWN:       # a failed upsc also says on_battery=False
                ups_on_battery = False
        except Exception:
            pass
    if config.proxmox_targets:
        seed = config.proxmox_targets[0]
        tid = resolve_secret(seed.token_id_env)
        tsec = resolve_secret(seed.token_secret_env)
        if tid and tsec:
            try:
                ptopo = query_proxmox_cluster_topology(seed.url, tid, tsec, verify_tls=seed.verify_tls)
                cluster_quorate = True if ptopo.standalone else ptopo.quorate
                pve_summary = {
                    "cluster_name": ptopo.cluster_name,
                    "quorate": ptopo.quorate,
                    "nodes": [{"name": n.name, "online": n.online} for n in ptopo.nodes],
                    "guests": [{"vmid": g.vmid, "type": g.guest_type, "name": g.name, "node": g.node, "status": g.status} for g in ptopo.guests],
                    "usb_ups_devices": ptopo.usb_ups_devices,
                }
            except Exception:
                pass

    report = None
    try:
        report = run_datacenter_cleanup(
            config,
            actions=action_list,
            apply=do_apply,
            approved=approved,
            max_age_days=max_age_days,
            wan_state=wan_state,
            ups_on_battery=ups_on_battery,
            cluster_quorate=cluster_quorate,
            proxmox_summary=pve_summary,
            use_llm_gate=not no_llm,
        )
        if record_dir is not None:
            record_bundle(config, report, record_dir, anonymize_hosts=anonymize_hosts)
    finally:
        # Always audited, also when the run or the bundle failed half way.
        details: dict = {"requested_apply": do_apply, "approved": approved, "completed": report is not None}
        if report is not None:
            details.update(
                targets=len(report.targets),
                blocked_actions=sum(a.status == "blocked" for t in report.targets for a in t.actions),
                reclaimable_mb=round(report.total_reclaimable_bytes / (1024 * 1024), 2),
                reclaimed_mb=round(report.total_reclaimed_bytes / (1024 * 1024), 2),
                verified_clean=report.verified_clean,
            )
        _build_store(config).record_action("datacenter", "cleanup", report.mode if report else "failed", details)
    if as_json:
        click.echo(json.dumps(asdict(report), indent=2))
        return
    click.echo(
        f"[clawops cleanup] mode={report.mode} | targets={len(report.targets)} | "
        f"reclaimable={round(report.total_reclaimable_bytes / (1024 * 1024), 2)} MiB | "
        f"reclaimed={round(report.total_reclaimed_bytes / (1024 * 1024), 2)} MiB | "
        f"wan={report.preflight.wan_state} | ups_battery={report.preflight.ups_on_battery} | "
        f"quorate={report.preflight.cluster_quorate}"
    )
    for reason in report.preflight.blocked_reasons:
        click.echo(f"  not safe to apply: {reason}")
    for t in report.targets:
        click.echo(f"  - {t.target_name} ({t.target_kind}, dry_run={t.dry_run}): {len(t.actions)} action(s), healthy={t.healthy_after}")
        for a in t.actions:
            mb = round((a.reclaimed_bytes if not a.dry_run else a.reclaimable_bytes) / (1024 * 1024), 2)
            click.echo(f"      * {a.action}: {a.status} | gate={a.gate_verdict}({a.gate_stage}) | {mb} MiB")
        for note in t.notes:
            click.echo(f"      note: {note}")
    if report.bundle_dir:
        click.echo(f"  Scrubbed demo bundle written and checked for leaks: {report.bundle_dir}")


def _configured_target_names(config: ClawOpsConfig) -> list[str] | None:
    """Names a plan may target. None when nothing is configured (the verifier then reports `targets_unverified`)."""
    names = [t.name for t in (*config.proxmox_targets, *config.idrac_targets, *config.generic_targets,
                              *config.remote_nodes)]
    names += [t.node for t in config.proxmox_targets]
    names += [t.name for t in (config.unifi, config.headscale) if t is not None]
    names += [t.name for t in (config.workstation, config.os_info, config.ups, config.storage_probe) if t.enabled]
    if not names:
        return None
    return [n.strip() for n in names] + list(config.gating.allowlisted_mutable_targets)


@main.command("verify-plan")
@click.argument("plan_file", type=click.Path(exists=True, path_type=Path))
@click.option("--request", "user_request", required=True, help="Original human request to check plan scope against.")
@click.option("--external-ai", is_flag=True, help="Mark plan as authored by an external/user AI (forces local 14B second-opinion audit).")
@click.option("--second-opinion", is_flag=True, help="Force local 14B secondary-opinion dependency & supply-chain audit.")
@click.option("--no-llm", is_flag=True, help="Run Stage-0 deterministic anti-poison & OS package registry checks only (never reports ready for approval).")
@click.option("--json", "as_json", is_flag=True, help="Emit structured JSON verification result.")
@click.pass_context
def verify_plan(
    ctx: click.Context,
    plan_file: Path,
    user_request: str,
    external_ai: bool,
    second_opinion: bool,
    no_llm: bool,
    as_json: bool,
) -> None:
    """Verify an AI-proposed human-readable plan via Stage-0 package oracle, 3B gate, and 14B second opinion."""
    from dataclasses import asdict
    import yaml as _yaml
    from clawops.plan_verifier import ExecutionPlan, verify_execution_plan

    config: ClawOpsConfig = ctx.obj["config"]
    raw_text = plan_file.read_text(encoding="utf-8")
    try:
        raw_data = _yaml.safe_load(raw_text)
        if not isinstance(raw_data, dict):
            raise ValueError("Plan file must contain a JSON or YAML object.")
        if external_ai:
            raw_data["external_ai_author"] = True
        plan = ExecutionPlan.model_validate(raw_data)
    except Exception as exc:
        raise click.ClickException(f"Invalid plan file: {exc}") from exc

    res = verify_execution_plan(
        plan,
        user_request=user_request,
        ollama_cfg=config.ollama,
        allowed_targets=_configured_target_names(config),
        enable_llm=not no_llm,
        force_second_opinion=second_opinion,
    )
    _build_store(config).record_action(
        "operator",
        "verify_plan",
        res.verdict,
        {
            "external_ai": plan.external_ai_author,
            "packages": len(res.package_checks),
            "blockers": len(res.stage0_blockers),
            "second_opinion_ran": bool(res.second_opinion_review and res.second_opinion_review.ran),
        },
    )
    if as_json:
        click.echo(json.dumps(asdict(res), indent=2))
    else:
        click.echo(res.human_plan_markdown)
        click.echo("")
        click.echo(f"=== Plan Verification Verdict: {res.verdict.upper()} (requires_human_approval={res.requires_human_approval}) ===")
        if res.package_checks:
            click.echo("Package Registry Oracle:")
            for pc in res.package_checks:
                click.echo(f"  - {pc.package}: {pc.status} ({pc.detail})")
        for b in res.stage0_blockers:
            click.echo(f"  [BLOCKER] {b}")
        for w in res.stage0_warnings:
            click.echo(f"  [WARNING] {w}")
        if res.primary_review:
            click.echo(f"Primary 3B ({res.primary_review.model}): {res.primary_review.verdict} — {res.primary_review.rationale}")
        if res.second_opinion_review:
            click.echo(f"Second-Opinion 14B ({res.second_opinion_review.model}): {res.second_opinion_review.verdict} — {res.second_opinion_review.rationale}")
        if res.unforeseen_dependencies:
            click.echo("Unforeseen / Missing Dependencies Flagged:")
            for dep in res.unforeseen_dependencies:
                click.echo(f"  * {dep}")
    if res.verdict == "rejected":
        sys.exit(2)
    if res.verdict == "needs_revision":
        sys.exit(1)


from clawops.setup_cli import register as _register_setup  # noqa: E402

_register_setup(main)

from clawops.approvals_cli import register as _register_approvals  # noqa: E402

_register_approvals(main)


if __name__ == "__main__":
    main()
