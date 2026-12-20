"""Sandbox simulation commands for the OpenClaw simulator. Demo only, never part of the live path."""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import click

from clawops.demo.data import SCENARIOS, sample_config, sample_rows
from clawops.tui import Fleet, answer, discord_preview

_REFRESH_SECONDS = 15


def feed_file() -> Path:
    return Path(os.environ.get("CLAWOPS_SIM_DIR", "/sandbox")) / ".ccops-simulation"


@click.command("sandbox-feed")
@click.option("--scenario", type=click.Choice(SCENARIOS), default="normal", show_default=True)
@click.option("--once", is_flag=True, help="Publish one frame and exit.")
def sandbox_feed(scenario: str, once: bool) -> None:
    """Operator only. Publish synthetic readings every 15 seconds until stopped."""
    path = feed_file()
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
        rows = sample_rows(self.scenario in ("wan2", "outage"), self.scenario in ("battery", "outage"),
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
        if (len(data) > 80 or version != "ccops-v1" or scenario not in SCENARIOS
                or not stamp.isdecimal() or len(stamp) != 19):
            raise ValueError
        return _Simulation(int(stamp) / 1_000_000_000, scenario)
    except (OSError, ValueError) as exc:
        raise click.ClickException("Simulation unavailable. Hold for a valid operator feed.") from exc


@click.command("sandbox-query")
@click.argument("request")
def sandbox_query(request: str) -> None:
    """Return a single synthetic OpenClaw preview without opening a host store."""
    path = feed_file()
    sample = _read_simulation(path)
    config = sample_config(path.parent)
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



def register(main: click.Group) -> None:
    main.add_command(sandbox_feed)
    main.add_command(sandbox_query)
