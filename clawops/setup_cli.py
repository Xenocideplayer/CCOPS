"""`clawops discover` and `clawops setup`: find devices and write a working local config."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import click
import yaml
from rich.console import Console
from rich.table import Table

from clawops import discovery
from clawops.config import ClawOpsConfig, _StrictLoader

DEFAULT_CONFIG = Path("config/clawops.local.yaml")
console = Console()


def _scan(network: str | None, *, existing: set[str] | None = None) -> discovery.ScanResult:
    net = network or discovery.detect_network()
    if not net:
        raise click.ClickException("Could not work out your network. Pass one, for example --network 192.168.1.0/24.")  # privacy-ok
    try:
        discovery.parse_network(net)
    except discovery.ScanError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Scanning {net}. This only checks a few ports and reads public front pages. It never logs in.")
    last = {"phase": ""}

    def progress(phase: str, done: int, total: int) -> None:
        if phase != last["phase"]:
            last["phase"] = phase
            click.echo(f"  {phase}...")

    return discovery.scan(net, progress=progress, monitored_hosts=existing or set())


def _table(devices: list[discovery.Device]) -> Table:
    t = Table(show_lines=False)
    for col in ("#", "Address", "Found", "Confidence", "Will monitor as", "Status"):
        t.add_column(col)
    for i, d in enumerate(devices, 1):
        t.add_row(str(i), d.ip, d.label, d.confidence, f"{d.name} ({d.section})",
                  "already monitored" if d.monitored else "new")
    return t


def _pick(devices: list[discovery.Device], answer: str) -> list[discovery.Device]:
    text = answer.strip().lower()
    if text in ("", "all"):
        return [d for d in devices if not d.monitored]
    if text in ("none", "n", "q"):
        return []
    chosen: list[discovery.Device] = []
    for part in text.replace(" ", "").split(","):
        lo, _, hi = part.partition("-")
        try:
            rng = range(int(lo), int(hi or lo) + 1)
        except ValueError as exc:
            raise click.ClickException(f"Could not read {part!r}. Use numbers like 1,3-5.") from exc
        for n in rng:
            if not 1 <= n <= len(devices):
                raise click.ClickException(f"There is no device {n}.")
            if devices[n - 1] not in chosen:
                chosen.append(devices[n - 1])
    return chosen


def _write_atomic(path: Path, text: str) -> None:
    # Unpredictable temporary names (created new, owner-only), so a planted file or symlink at a fixed name is never
    # written through; os.replace swaps the name itself and does not follow a symlink at the destination.
    import tempfile

    def _new_file(data: bytes) -> str:
        fd, name = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".part")
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return name

    path.parent.mkdir(parents=True, exist_ok=True)
    leftovers: list[str] = []
    try:
        tmp = _new_file(text.encode("utf-8"))
        leftovers.append(tmp)
        if path.exists():
            bak_tmp = _new_file(path.read_bytes())
            leftovers.append(bak_tmp)
            os.replace(bak_tmp, path.with_suffix(path.suffix + ".bak"))
            leftovers.remove(bak_tmp)
        os.replace(tmp, path)
        leftovers.remove(tmp)
    finally:
        for name in leftovers:                      # a failed swap must not leave stray files next to the config
            try:
                os.unlink(name)
            except OSError:
                pass


def register(main: click.Group) -> None:
    @main.command("discover")
    @click.option("--network", default=None, help="Range to scan, for example 192.168.1.0/24. Default: your own /24.")  # privacy-ok
    @click.option("--json", "as_json", is_flag=True, help="Print the findings as JSON.")
    def discover(network: str | None, as_json: bool) -> None:
        """Find devices on your network and say how each would be monitored. Changes nothing."""
        result = _scan(network)
        if as_json:
            import json
            click.echo(json.dumps({"network": result.network, "devices": [d.public() for d in result.devices]}, indent=2))
            return
        console.print(_table(result.devices))
        click.echo(f"{len(result.devices)} devices found among {result.hosts_scanned} addresses in {result.seconds}s.")
        click.echo("Run `clawops setup` to choose which ones to monitor.")

    @main.command("setup")
    @click.option("--network", default=None, help="Range to scan. Default: your own /24.")
    @click.option("--yes", "assume_yes", is_flag=True, help="Monitor every new device found without asking.")
    @click.option("--output", type=click.Path(path_type=Path), default=None,
                  help=f"Config file to create or extend (default: {DEFAULT_CONFIG}).")
    @click.pass_context
    def setup(ctx: click.Context, network: str | None, assume_yes: bool, output: Path | None) -> None:
        """Guided setup: scan, choose devices, write (or extend) your local config."""
        out = output or ctx.obj.get("config_path") or DEFAULT_CONFIG
        existing: dict = {}
        if out.exists():
            try:
                existing = yaml.load(out.read_text(encoding="utf-8"), Loader=_StrictLoader) or {}   # noqa: S506 - SafeLoader subclass
                if not isinstance(existing, dict):
                    raise ValueError("not a mapping")
            except (yaml.YAMLError, UnicodeDecodeError, OSError, ValueError, TypeError, RecursionError) as exc:
                raise click.ClickException(f"{out} exists but cannot be read as a config ({type(exc).__name__}). Fix or move it first.") from None
            try:
                known = discovery.monitored_hosts(ClawOpsConfig.model_validate(existing))
            except Exception as exc:
                raise click.ClickException(f"{out} exists but is not a valid config ({type(exc).__name__}). Fix or move it first.") from exc
        else:
            known = set()
        result = _scan(network, existing=known)
        if not result.devices:
            click.echo("No devices answered. Check the network range and that you are on that network.")
            return
        console.print(_table(result.devices))
        fresh = [d for d in result.devices if not d.monitored]
        if not fresh:
            click.echo("Everything found is already monitored.")
            return
        answer = "all" if assume_yes else click.prompt(
            "Which should be monitored? (all / none / numbers like 1,3-5)", default="all")
        chosen = _pick(result.devices, answer)
        if not chosen:
            click.echo("Nothing selected. No file written.")
            return
        selections = [discovery.Selection(d, d.name) for d in chosen]
        try:
            new_cfg, needs, notes = discovery.build_config(selections)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        merged, added, skipped = discovery.merge_config(existing, new_cfg)
        if not sys.platform.startswith("linux") and "workstation" not in merged:
            # The workstation check reads Linux tools; on this machine it can only report "unknown".
            merged["workstation"] = {"enabled": False}
            notes = [*notes, "This computer is not Linux, so the workstation check is turned off (use os_info for its details)."]
        try:
            ClawOpsConfig.model_validate(merged)
        except ValueError as exc:
            raise click.ClickException(f"The merged configuration would not load: {exc}") from exc
        had_comments = out.exists() and any(l.lstrip().startswith("#") for l in out.read_text(encoding="utf-8").splitlines()
                                            if not l.startswith("# Generated by ClawCenterOPS") and not l.startswith("# Secrets are NOT")
                                            and not l.startswith("# Keep this file") and not l.startswith("#   ") and l.strip() != "#"
                                            and not l.startswith("# Set these environment"))
        _write_atomic(out, discovery.render_yaml(merged, needs, notes))
        if had_comments:
            click.echo("  note: comments in the old file are not carried over. The previous file is saved next to it as a .bak.")
        click.echo(f"\nWrote {out} ({len(added)} added, {len(skipped)} skipped as duplicates).")
        if needs:
            click.echo("\nStep 2. Set these environment variables with a read-only account for each device:")
            for n in needs:
                click.echo(f"  {n}")
        for n in notes:
            click.echo(f"  note: {n}")
        click.echo("\nStep 3. Check it:   clawops --config " + str(out) + " doctor")
        click.echo("Step 4. Watch it:   clawops --config " + str(out) + " gui")
