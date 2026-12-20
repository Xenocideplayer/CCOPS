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
from clawops.config import ClawOpsConfig, load_config
from clawops.gatekeeper import CommandSafetyGate
from clawops.state_machine import UpdateStateMachine
from clawops.store import StateStore
from clawops.tui import (
    HELP, Fleet, answer, discord_preview, recent_decisions, render_dashboard, run_tui,
)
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
    if ctx.invoked_subcommand in ("chat", "sandbox-feed", "sandbox-query", "gui", "discover", "setup"):
        # The offline demo must not even read a host config or its credentials.
        ctx.obj["config_path"] = config_path
    else:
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


def _demo_id(n: int) -> str:
    return f"node-{n:02}" + {1: "-R730", 4: "-R710"}.get(n, "")


def _sample_rows(backup: bool, battery: bool, disk: bool, missing: bool) -> list[dict]:
    rows = []

    def add(target_id, source, status, summary, payload):
        rows.append(dict(target_id=target_id, source=source, status=status, summary=summary, payload=payload))

    for n in range(1, 9):
        source = {4: "idrac", 6: "workstation", 7: "headscale"}.get(n, "proxmox")
        metrics = {"cpu_pct": 10 + 8 * n, "mem_pct": 28 + 5 * n}
        if n == 1:
            metrics.update(degraded_vds=int(disk), failed_pds=int(disk), bbu_issues=0)
        elif n == 4:
            metrics = {"transport": "ipmi", "max_temp_c": 42, "power_watts": 127, "max_fan_rpm": 3200}
        elif n == 6:
            metrics = {"disk_root_pct": 63, "percentage_used": 21, "temp_c": 39,
                       "passed": True, "media_errors": 0, "reallocated_sectors": 0}
        elif n == 7:
            metrics = {"online_nodes": 5, "total_nodes": 6, "offline_count": 1, "expired_key_count": 1}
        if missing and n in (4, 7):
            metrics = {}
        status = "critical" if n == 7 and not missing else "degraded" if n == 1 and disk else "healthy"
        add(_demo_id(n), source, status, "Sample workload",
            {"metrics": metrics, "pending_updates": 0 if n in (4, 7) else n})
    add("uplink", "unifi", "degraded" if backup else "healthy", "Sample WAN",
        {"metrics": {} if missing else {
            "wan_state": "backup_failover" if backup else "primary_healthy",
            "active_wan": "WAN2" if backup else "WAN1", "wan1_up": not backup,
        }})
    add("power", "ups", "degraded" if battery else "healthy", "Sample UPS",
        {"metrics": {"ups_status": "OB DISCHRG" if battery else "OL CHRG",
                     "on_battery": battery, "low_battery": False,
                     "battery_charge_pct": 72 if battery else 100,
                     "battery_runtime_s": 1080 if battery else 3600}})
    return rows


def _demo_readings(store: StateStore, backup: bool, battery: bool, disk: bool, missing: bool = False) -> None:
    for row in _sample_rows(backup, battery, disk, missing):
        store.record_snapshot(**row)


def _sample_config(directory: Path) -> ClawOpsConfig:
    return ClawOpsConfig(
        mode="mock", workstation={"enabled": False}, storage={"data_dir": directory},
        gating={"allowlisted_mutable_targets": [_demo_id(n) for n in range(1, 9) if n not in (4, 7)]},
    )


_SCENARIOS = ("normal", "battery", "wan2", "disk", "missing", "outage")
_REFRESH_SECONDS = 15


def _feed_file() -> Path:
    return Path(os.environ.get("CLAWOPS_SIM_DIR", "/sandbox")) / ".ccops-simulation"


@main.command("sandbox-feed")
@click.option("--scenario", type=click.Choice(_SCENARIOS), default="normal", show_default=True)
@click.option("--once", is_flag=True, help="Publish one frame and exit.")
def sandbox_feed(scenario: str, once: bool) -> None:
    """Operator only. Publish synthetic readings every 15 seconds until stopped."""
    path = _feed_file()
    while True:
        # Only a scenario and its original sample time cross the process boundary.
        # Replace atomically so readers see consecutive complete frames.
        try:
            with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
                frame = Path(scratch) / "frame"
                frame.write_text(f"ccops-v1 {time.time_ns()} {scenario}", encoding="ascii")
                frame.replace(path)
        except OSError as exc:
            raise click.ClickException("Simulation directory missing or unwritable.") from exc
        click.echo(f"Synthetic fleet · {scenario}")
        if once:
            return
        time.sleep(_REFRESH_SECONDS)


@dataclass(frozen=True)
class _Simulation:
    ts: float
    scenario: str

    def latest_snapshots(self) -> list[dict]:
        rows = _sample_rows(self.scenario in ("wan2", "outage"), self.scenario in ("battery", "outage"),
                            self.scenario == "disk", self.scenario == "missing")
        return [dict(row, ts=self.ts) for row in rows]

    def recent_actions(self, limit: int = 20) -> list[dict]:
        return [
            {"ts": self.ts, "action_type": "canary_rollback", "outcome": "restored", "details": {}},
            {"ts": self.ts, "action_type": "canary_update", "outcome": "deferred", "details": {}},
            {"ts": self.ts, "action_type": "gate", "outcome": "dangerous", "details": {"stage": "fail_closed"}},
        ][:limit]


def _read_simulation(path: Path) -> _Simulation:
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError
        with path.open("rb") as stream:
            data = stream.read(81)
        version, stamp, scenario = data.decode("ascii").split(" ")
        if (len(data) > 80 or version != "ccops-v1" or scenario not in _SCENARIOS
                or not stamp.isdecimal() or len(stamp) != 19):
            raise ValueError
        return _Simulation(int(stamp) / 1_000_000_000, scenario)
    except (OSError, ValueError) as exc:
        raise click.ClickException("Simulation unavailable. Hold for a valid operator feed.") from exc


@main.command("sandbox-query")
@click.argument("request")
def sandbox_query(request: str) -> None:
    """Return a single synthetic OpenClaw preview without opening a host store."""
    path = _feed_file()
    sample = _read_simulation(path)
    config = _sample_config(path.parent)
    fleet = Fleet.read(config, sample)
    if not 0 <= fleet.now - sample.ts <= 3 * config.poll_interval_seconds:
        raise click.ClickException("Simulation stale or clock invalid. Hold for fresh readings.")
    try:
        result = answer(config, sample, fleet, request)
    except ValueError as exc:
        raise click.ClickException("Unsupported simulation request.") from exc
    result.pop("details", None)
    result["title"] = "SIMULATION · " + result["title"]
    if request == "review":
        result = discord_preview(result)
    click.echo(json.dumps(result))


def _simulate_card(config: ClawOpsConfig, store: StateStore, fleet: Fleet, line: str) -> dict:
    """Rehearse a response only against the seeded, temporary demo store."""
    result = answer(config, store, fleet, "review")
    if line == "card approve":
        feedback = "Approval unavailable. The block stands."
    elif line == "card deny":
        feedback = "Denial preview. The block stands."
    else:
        feedback = "Try card deny or card approve. No response will be sent."
    result["lines"].append(feedback)
    return result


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
        _chat_session(load_config(ctx.obj["config_path"]), request, as_json, card)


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


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="Loopback address only.")
@click.option("--port", type=int, default=8765, show_default=True, help="First port to try.")
@click.option("--demo", is_flag=True, help="Offline synthetic fleet. Reads no host config or credentials.")
@click.option("--no-poll", is_flag=True, help="Only read the store. Let `clawops collect` do the polling.")
@click.option("--llm", is_flag=True, help="Allow Tier-1 Ollama triage and the CPU gate judge.")
@click.option("--no-open", is_flag=True, help="Do not open a browser tab.")
@click.pass_context
def gui(ctx: click.Context, host: str, port: int, demo: bool, no_poll: bool, llm: bool, no_open: bool) -> None:
    """Open the optional local web dashboard (read-only, loopback only)."""
    import atexit
    import webbrowser

    import uvicorn

    from clawops.gui import ALLOWED_HOSTS, create_app
    from clawops.gui.demo import DemoFeed

    if host.lower() not in {h.strip("[]") for h in ALLOWED_HOSTS}:
        raise click.ClickException("The GUI has no login. Use 127.0.0.1, localhost or ::1 only.")
    if demo:
        config, store, feed, directory = DemoFeed.create()
        atexit.register(shutil.rmtree, directory, True)
    else:
        config = load_config(ctx.obj["config_path"])
        store, feed = _build_store(config), None
    app = create_app(config, store, demo=feed, poll=not no_poll, llm=llm)
    port = _free_port(host, port)
    shown = f"[{host}]" if ":" in host else host
    url = f"http://{shown}:{port}/"
    click.echo(f"ClawCenterOPS GUI{' (offline demo)' if demo else ''} at {url}  (Ctrl+C to stop)")
    if not no_open:
        webbrowser.open(url)
    uvicorn.run(app, host=host, port=port, log_level="warning")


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
    # Do not persist operator text, scope, allowed targets or model explanations.
    _build_store(config).record_action("operator", "gate", verdict.verdict, {"stage": verdict.stage})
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


from clawops.setup_cli import register as _register_setup  # noqa: E402

_register_setup(main)


if __name__ == "__main__":
    main()
