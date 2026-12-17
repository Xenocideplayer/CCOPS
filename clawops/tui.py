"""Rich live operator TUI dashboard for ClawOps."""

from __future__ import annotations

import time
from datetime import datetime, timezone

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from clawops.collector import CollectorEngine
from clawops.config import ClawOpsConfig
from clawops.store import StateStore


def _status_style(status: str) -> str:
    return {
        "healthy": "bold green",
        "degraded": "bold yellow",
        "critical": "bold red",
    }.get(status.lower(), "dim")


def render_dashboard(config: ClawOpsConfig, store: StateStore, total_llm_calls: int = 0) -> Group:
    """Build a Rich renderable representing current homelab, WAN, incident, and deployment state."""
    snapshots = store.latest_snapshots()
    incidents = store.recent_incidents(limit=6)
    deployments = store.recent_deployments(limit=5)

    wan_badge = Text("WAN: unknown", style="dim")
    for snap in snapshots:
        if snap["source"] == "unifi":
            wan_state = str(snap["payload"].get("metrics", {}).get("wan_state", "unknown"))
            if wan_state == "primary_healthy":
                wan_badge = Text("WAN1 PRIMARY HEALTHY", style="bold green")
            elif wan_state == "backup_failover":
                wan_badge = Text("WAN2 FAILOVER (UPDATES DEFERRED)", style="bold yellow")
            else:
                wan_badge = Text(f"WAN {wan_state.upper()}", style="bold red")
            break

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    header = Text.assemble(
        ("ClawOps Supervisor", "bold cyan"),
        (f"  |  mode={config.mode}  |  ", "white"),
        wan_badge,
        (f"  |  Tier-1 LLM calls={total_llm_calls}  |  {now_str}", "dim"),
    )

    fleet_table = Table(title="Fleet & Workstation Health (Tier-0)", expand=True)
    fleet_table.add_column("Target", style="bold")
    fleet_table.add_column("Source", width=12)
    fleet_table.add_column("Status", width=10)
    fleet_table.add_column("Summary")
    fleet_table.add_column("Updates", justify="right", width=8)

    if not snapshots:
        fleet_table.add_row("-", "-", "pending", "Waiting for first Tier-0 poll...", "-")
    else:
        for snap in snapshots:
            status = str(snap["status"])
            updates = snap["payload"].get("pending_updates", 0)
            fleet_table.add_row(
                str(snap["target_id"]),
                str(snap["source"]),
                Text(status.upper(), style=_status_style(status)),
                str(snap["summary"]),
                str(updates),
            )

    inc_table = Table(title="Recent Incidents & Security Alerts", expand=True)
    inc_table.add_column("ID", width=5)
    inc_table.add_column("Target", width=18)
    inc_table.add_column("Severity", width=10)
    inc_table.add_column("Category", width=12)
    inc_table.add_column("Brief")

    if not incidents:
        inc_table.add_row("-", "-", Text("CLEAN", style="green"), "-", "No active incidents (0 LLM tokens used).")
    else:
        for inc in incidents:
            sev = str(inc["severity"])
            badge = "INJECTION! " if inc["injection_detected"] else ""
            triage = inc.get("triage") or {}
            hyp = triage.get("root_cause_hypothesis") or inc["summary"]
            inc_table.add_row(
                str(inc["id"]),
                str(inc["target_id"]),
                Text(sev.upper(), style="bold red" if sev in ("critical", "high") else "yellow"),
                str(inc["category"]),
                f"{badge}{hyp}",
            )

    dep_table = Table(title="Recent Updates & Rollbacks", expand=True)
    dep_table.add_column("Target", width=16)
    dep_table.add_column("Transition", width=18)
    dep_table.add_column("State", width=14)
    dep_table.add_column("Reason")

    if not deployments:
        dep_table.add_row("-", "-", "idle", "No deployments recorded yet.")
    else:
        for dep in deployments:
            st = str(dep["state"])
            st_style = "green" if st == "committed" else "yellow" if st == "rolled_back" else "red"
            dep_table.add_row(
                str(dep["target_id"]),
                f"{dep['from_version']} -> {dep['to_version']}",
                Text(st, style=st_style),
                str(dep["reason"]),
            )

    return Group(
        Panel(header, border_style="cyan"),
        fleet_table,
        inc_table,
        dep_table,
    )


def run_tui(
    config: ClawOpsConfig,
    store: StateStore,
    once: bool = False,
    refresh_seconds: float = 5.0,
    enable_llm_triage: bool = True,
) -> None:
    """Run the interactive Rich dashboard (or render one snapshot if once=True)."""
    console = Console()
    engine = CollectorEngine(config, store)
    total_llm_calls = 0

    if once:
        report = engine.poll_once(enable_llm_triage=enable_llm_triage)
        total_llm_calls += report.llm_calls_made
        console.print(render_dashboard(config, store, total_llm_calls=total_llm_calls))
        return

    with Live(
        render_dashboard(config, store, total_llm_calls=total_llm_calls),
        console=console,
        refresh_per_second=1,
    ) as live:
        try:
            while True:
                report = engine.poll_once(enable_llm_triage=enable_llm_triage)
                total_llm_calls += report.llm_calls_made
                live.update(render_dashboard(config, store, total_llm_calls=total_llm_calls))
                time.sleep(max(1.0, refresh_seconds))
        except KeyboardInterrupt:
            pass
