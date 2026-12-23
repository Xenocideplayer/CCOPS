"""`clawops approvals ...`: the terminal and Discord side of the approval queue."""

from __future__ import annotations

import json
import sys
import time

import click

from clawops.approvals import VIA, ApprovalError, ApprovalQueue
from clawops.config import ClawOpsConfig
from clawops.store import StateStore


def _queue(ctx: click.Context) -> ApprovalQueue:
    config: ClawOpsConfig = ctx.obj["config"]
    store = StateStore(config.storage.data_dir, config.storage.retention_days,
                       config.storage.max_jsonl_bytes, config.storage.max_jsonl_backups)
    return ApprovalQueue(store, config)


def _show(a: dict) -> None:
    left = max(0, int(a["expires"] - time.time()))
    click.echo(f"{a['id']}  [{a['state']}]  {a['verdict']}  target={a['target_id']}  expires in {left}s")
    click.echo(f"  scope:   {a['scope']}")
    click.echo(f"  command: {a['command']}")
    if a["detail"]:
        click.echo("  complete plan:")
        for line in a["detail"].split("\n"):
            click.echo(f"    | {line}")
    if "[REDACTED" in a["command"]:
        click.echo("  warning: part of this command was redacted for display. Check the full command on the host before approving.")
    if a["reason"]:
        click.echo(f"  why:     {a['reason']}")


def register(main: click.Group) -> None:
    @main.group("approvals")
    def approvals() -> None:
        """Review blocked commands. Approve or deny from here, the GUI or Discord; the first answer wins."""

    @approvals.command("list")
    @click.option("--json", "as_json", is_flag=True)
    @click.pass_context
    def list_(ctx: click.Context, as_json: bool) -> None:
        """Show requests waiting for a decision."""
        items = _queue(ctx).pending()
        if as_json:
            click.echo(json.dumps(items))
            return
        if not items:
            click.echo("Nothing is waiting for approval.")
        for a in items:
            _show(a)

    @approvals.command("show")
    @click.argument("approval_id")
    @click.pass_context
    def show(ctx: click.Context, approval_id: str) -> None:
        a = _queue(ctx).get(approval_id)
        if a is None:
            raise click.ClickException("No such approval request.")
        _show(a)

    def _decide(ctx: click.Context, approval_id: str, approve: bool, via: str, yes: bool) -> None:
        q = _queue(ctx)
        a = q.get(approval_id)
        if a is None:
            raise click.ClickException("No such approval request.")
        if a["state"] != "pending":
            raise click.ClickException(f"Already {a['state']}.")
        _show(a)
        if not yes:
            word = "approve" if approve else "deny"
            typed = click.prompt(f"Type the request id to {word} it", default="", show_default=False)
            if typed.strip() != approval_id:
                raise click.ClickException("Not confirmed. Nothing changed.")
        try:
            done = q.decide(approval_id, approve, via, fingerprint_prefix=a["fingerprint"])
        except ApprovalError as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"{done['id']} {done['state']} via {via}.")

    for name, flag in (("approve", True), ("deny", False)):
        @approvals.command(name)
        @click.argument("approval_id")
        @click.option("--via", type=click.Choice([v for v in VIA if v != "gui"]), default="cli", show_default=True,
                      help="Where the decision came from, for the audit log. The GUI records itself.")
        @click.option("--yes", is_flag=True, help="Skip the confirmation prompt (used by the Discord skill).")
        @click.pass_context
        def _cmd(ctx: click.Context, approval_id: str, via: str, yes: bool, _flag: bool = flag) -> None:
            _decide(ctx, approval_id, _flag, via, yes)
        _cmd.help = f"{name.capitalize()} a waiting request."

    @approvals.command("consume")
    @click.option("--command", "command_text", required=True)
    @click.option("--scope", required=True)
    @click.option("--target", required=True)
    @click.pass_context
    def consume(ctx: click.Context, command_text: str, scope: str, target: str) -> None:
        """For the executor: exit 0 once if this exact command was approved, otherwise exit 3. Uses the approval up."""
        if _queue(ctx).consume(command_text, scope, target):
            click.echo("approved")
            return
        click.echo("not approved", err=True)
        sys.exit(3)
