"""`clawops discover` and `clawops setup`: find devices and write a working local config."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

import click
import yaml
from rich.console import Console
from rich.table import Table

from clawops import discovery, gateway_discovery
from clawops.config import ClawOpsConfig, _StrictLoader

DEFAULT_CONFIG = Path("config/clawops.local.yaml")
console = Console()


def _interactive() -> bool:
    return sys.stdin.isatty()


def _configured_hosts(path: Path | None) -> tuple[set[str], set[str]]:
    """Hosts the operator already configured as (Proxmox, UniFi). An unreadable config vouches for no host."""
    try:
        source = path or DEFAULT_CONFIG
        cfg = ClawOpsConfig.model_validate(yaml.load(source.read_text(encoding="utf-8"), Loader=_StrictLoader) or {})   # noqa: S506
    except Exception:
        return set(), set()
    pve = {(urlsplit(t.url).hostname or "").lower() for t in cfg.proxmox_targets}
    uni = {(urlsplit(cfg.unifi.url).hostname or "").lower()} if cfg.unifi is not None else set()
    return pve - {""}, uni - {""}


def _configured_pve_tokens(path: Path | None) -> dict[str, tuple[str, str]]:
    """host -> (token id, token secret) for configured Proxmox targets whose own variables are set.

    Being in the config is not enough to earn the shared PROXMOX_TOKEN_*: `setup` writes entries from a scan, so an entry may
    describe a device that only claims to be Proxmox. The operator vouches for a host by setting that entry's own token.
    """
    try:
        cfg = ClawOpsConfig.model_validate(
            yaml.load((path or DEFAULT_CONFIG).read_text(encoding="utf-8"), Loader=_StrictLoader) or {})   # noqa: S506
    except Exception:
        return {}
    out: dict[str, tuple[str, str]] = {}
    for t in cfg.proxmox_targets:
        host = (urlsplit(t.url).hostname or "").lower()
        pair = (gateway_discovery.resolve_secret(t.token_id_env), gateway_discovery.resolve_secret(t.token_secret_env))
        if host and all(pair):
            out.setdefault(host, pair)
    return out


def _may_send_credential(url: str, what: str, trusted: set[str], *, interactive: bool, flag: str, err: bool) -> bool:
    """A credential only goes over https, and only to a host the operator configured, typed, or confirms now.

    What a scanned device says about itself (title, Server header) proves nothing: anything on the LAN can claim it.
    """
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host:
        click.echo(f"  {what} not sent: {url} is not https.", err=err)
        return False
    if host in trusted:
        return True
    if interactive:
        return click.confirm(f"Send your {what} to {url}? Only say yes if you know this is your device.", default=False, err=err)
    click.echo(f"  {what} not sent: {host} was only found by scanning. Name it with {flag}, or add it to your config with its own token set.", err=err)
    return False


def _query_error(exc: Exception) -> str:
    hint = "; a self-signed certificate needs --insecure-tls" if "CERTIFICATE_VERIFY_FAILED" in str(exc) else ""
    return f"{type(exc).__name__}{hint}"


def _scan(
    network: str | None,
    *,
    existing: set[str] | None = None,
    err_progress: bool = False,
    use_gateway: bool = False,
    save_gateway_key: bool = False,
    proxmox_url: str | None = None,
    use_proxmox: bool = False,
    gateway_host: str | None = None,
    insecure_tls: bool = False,
    config_path: Path | None = None,
    assume_yes: bool = False,
) -> tuple[
    discovery.ScanResult,
    gateway_discovery.GatewayInfo | None,
    gateway_discovery.GatewayTopology | None,
    gateway_discovery.ProxmoxClusterTopology | None,
]:
    interactive = _interactive() and not assume_yes
    unifi_hosts = _configured_hosts(config_path)[1]
    pve_tokens = _configured_pve_tokens(config_path)
    pve_hosts = set(pve_tokens)
    if gateway_host:
        use_gateway = True
        unifi_hosts.add(gateway_host.strip().lower())
    if proxmox_url:
        use_proxmox = True
        typed_host = (urlsplit(proxmox_url).hostname or "").lower()
        pve_hosts.add(typed_host)
        pve_tokens.pop(typed_host, None)           # an address typed now gets the shared token, as before
    gw = gateway_discovery.probe_gateway(gateway_host)
    topo: gateway_discovery.GatewayTopology | None = None
    pve_topo: gateway_discovery.ProxmoxClusterTopology | None = None
    if gw is not None:
        click.echo(
            f"Gateway detected: {gw.ip} — {gw.label}"
            + (" (topology discovery supported)" if gw.supported_topology else ""),
            err=err_progress,
        )
        if gw.supported_topology and gw.vendor == "unifi":
            api_key = ""
            send = (use_gateway or save_gateway_key) and _may_send_credential(
                gw.url, "UniFi API key", unifi_hosts, interactive=interactive, flag="--gateway-host", err=err_progress)
            if send:
                api_key = gateway_discovery.resolve_secret(gw.default_secret_env)
            if send and not api_key:
                api_key = click.prompt(
                    f"Enter read-only {gw.label} API key ({gw.default_secret_env})",
                    hide_input=True,
                    default="",
                    show_default=False,
                    err=err_progress,
                ).strip()
                if api_key and (save_gateway_key or click.confirm(
                    f"Save {gw.default_secret_env} securely to {gateway_discovery.DEFAULT_SECRETS_FILE} (chmod 600)?",
                    default=True,
                    err=err_progress,
                )):
                    gateway_discovery.save_secret(gw.default_secret_env, api_key)
                    click.echo(f"  Saved {gw.default_secret_env} to {gateway_discovery.DEFAULT_SECRETS_FILE} (0600).", err=err_progress)
            if api_key:
                try:
                    topo = gateway_discovery.query_unifi_topology(gw, api_key, verify_tls=not insecure_tls)
                    click.echo(
                        f"  Gateway inventory: {topo.client_count} clients, {topo.infra_count} infra devices"
                        + (f", local domain={topo.local_domain}" if topo.local_domain else ""),
                        err=err_progress,
                    )
                except Exception as exc:
                    click.echo(f"  Gateway topology query skipped ({_query_error(exc)}); continuing with LAN scan.", err=err_progress)
            elif not (use_gateway or save_gateway_key):
                click.echo(
                    f"  Tip: pass --gateway to pull hostnames, local domain & manufacturer hints from {gw.label}.",
                    err=err_progress,
                )

    net = network or discovery.detect_network()
    if not net:
        raise click.ClickException("Could not work out your network. Pass one, for example --network 192.168.1.0/24.")  # privacy-ok
    try:
        discovery.parse_network(net)
    except discovery.ScanError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        f"Scanning {net}. This only checks a few ports and reads public front pages. It never logs in.",
        err=err_progress,
    )
    last = {"phase": ""}

    def progress(phase: str, done: int, total: int) -> None:
        if phase != last["phase"]:
            last["phase"] = phase
            click.echo(f"  {phase}...", err=err_progress)

    combined_hints: dict[str, dict[str, str]] = topo.discovery_hints() if topo else {}
    res = discovery.scan(
        net,
        progress=progress,
        monitored_hosts=existing or set(),
        gateway_ip=gw.ip if gw else "",
        gateway_hints=combined_hints,
    )

    # Optional Proxmox cluster pass: log into ONE node (read-only PVEAuditor token) to map the
    # entire clustered datacenter (all linked nodes, VMs, LXCs -> LAN IPs, and OS templates).
    # A saved token alone never triggers this, and a configured host with its own token wins over whatever answered first.
    # Such a host gets that token; the shared PROXMOX_TOKEN_* only goes to an address typed or confirmed now.
    found_pve = [d.entry["url"] for d in res.devices if d.kind == "proxmox"]
    found_pve.sort(key=lambda u: (urlsplit(u).hostname or "").lower() not in pve_hosts)
    seed_pve = proxmox_url or next(iter(found_pve), None)
    if seed_pve and use_proxmox and _may_send_credential(
        seed_pve, "Proxmox API token", pve_hosts, interactive=interactive, flag="--proxmox-url", err=err_progress
    ):
        own = pve_tokens.get((urlsplit(seed_pve).hostname or "").lower())
        tok_id, tok_sec = own or (gateway_discovery.resolve_secret("PROXMOX_TOKEN_ID"),
                                  gateway_discovery.resolve_secret("PROXMOX_TOKEN_SECRET"))
        if not tok_id or not tok_sec:
            tok_id = click.prompt(
                f"Enter read-only Proxmox API token ID for {seed_pve} (e.g. monitor@pve!ro)",
                default=tok_id,
                err=err_progress,
            ).strip()
            tok_sec = click.prompt(
                "Enter Proxmox API token secret (PROXMOX_TOKEN_SECRET)",
                hide_input=True,
                default="",
                show_default=False,
                err=err_progress,
            ).strip()
            if tok_id and tok_sec and (save_gateway_key or click.confirm(
                f"Save Proxmox read-only token securely to {gateway_discovery.DEFAULT_SECRETS_FILE} (chmod 600)?",
                default=True,
                err=err_progress,
            )):
                gateway_discovery.save_secret("PROXMOX_TOKEN_ID", tok_id)
                gateway_discovery.save_secret("PROXMOX_TOKEN_SECRET", tok_sec)
        if tok_id and tok_sec:
            try:
                pve_topo = gateway_discovery.query_proxmox_cluster_topology(
                    seed_pve,
                    tok_id,
                    tok_sec,
                    mac_to_ip=topo.mac_to_ip if topo else None,
                    verify_tls=not insecure_tls,
                )
                mapped_count = sum(1 for g in pve_topo.guests if g.ips)
                cname = pve_topo.cluster_name or "standalone"
                click.echo(
                    f"  Proxmox datacenter ({cname}): {len(pve_topo.nodes)} node(s), "
                    f"{len(pve_topo.guests)} VM/LXC(s) ({mapped_count} matched to LAN IPs), "
                    f"{len(pve_topo.templates)} OS template(s).",
                    err=err_progress,
                )
                if pve_topo.permission_warning:
                    click.echo(f"  WARNING: {pve_topo.permission_warning}", err=err_progress)
                # Merge Proxmox cluster node + VM/LXC hints onto discovered devices
                pve_hints = pve_topo.discovery_hints()
                merged = {**combined_hints, **pve_hints}
                if pve_hints:
                    res = discovery.scan(
                        net,
                        monitored_hosts=existing or set(),
                        gateway_ip=gw.ip if gw else "",
                        gateway_hints=merged,
                    )
            except Exception as exc:
                click.echo(f"  Proxmox cluster query skipped ({_query_error(exc)}); keeping LAN scan results.", err=err_progress)
    elif seed_pve and not use_proxmox:
        click.echo(
            "  Tip: pass --proxmox to discover all linked cluster nodes and map VMs/LXCs to their IPs.",
            err=err_progress,
        )

    return res, gw, topo, pve_topo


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


def _unpack_scan(raw: object) -> tuple[
    discovery.ScanResult,
    gateway_discovery.GatewayInfo | None,
    gateway_discovery.GatewayTopology | None,
    gateway_discovery.ProxmoxClusterTopology | None,
]:
    if isinstance(raw, tuple):
        return raw  # type: ignore[return-value]
    return raw, None, None, None  # type: ignore[return-value]


def register(main: click.Group) -> None:
    @main.command("discover")
    @click.option("--network", default=None, help="Range to scan, for example 192.168.1.0/24. Default: your own /24.")  # privacy-ok
    @click.option("--gateway", "use_gateway", is_flag=True, help="Query supported gateway (e.g. UniFi OS) read-only for domain, VLANs & device hints.")
    @click.option("--proxmox", "use_proxmox", is_flag=True, help="Query one Proxmox host read-only to map all cluster nodes, VMs, LXCs -> IPs, and templates.")
    @click.option("--gateway-host", default=None, help="Your UniFi gateway's IP. Allows sending it the API key without asking (implies --gateway).")
    @click.option("--insecure-tls", is_flag=True, help="Do not verify the certificate of the gateway or Proxmox host the credentials go to.")
    @click.option("--proxmox-url", default=None, help="Explicit seed Proxmox URL (e.g. https://192.168.1.9:8006).")  # privacy-ok
    @click.option("--save-gateway-key", is_flag=True, help="Prompt and save read-only API keys to ~/.config/clawops/secrets.env (chmod 600).")
    @click.option("--json", "as_json", is_flag=True, help="Print the findings as pure JSON on stdout.")
    @click.pass_context
    def discover(
        ctx: click.Context,
        network: str | None,
        use_gateway: bool,
        use_proxmox: bool,
        proxmox_url: str | None,
        save_gateway_key: bool,
        gateway_host: str | None,
        insecure_tls: bool,
        as_json: bool,
    ) -> None:
        """Find devices on your network and say how each would be monitored. Changes nothing."""
        result, gw, topo, pve_topo = _unpack_scan(
            _scan(
                network,
                err_progress=as_json,
                use_gateway=use_gateway,
                save_gateway_key=save_gateway_key,
                proxmox_url=proxmox_url,
                use_proxmox=use_proxmox,
                gateway_host=gateway_host,
                insecure_tls=insecure_tls,
                config_path=(ctx.obj or {}).get("config_path"),
            )
        )
        if as_json:
            import json
            payload: dict = {"network": result.network, "devices": [d.public() for d in result.devices]}
            if gw is not None:
                payload["gateway"] = {
                    "ip": gw.ip,
                    "vendor": gw.vendor,
                    "label": gw.label,
                    "supported_topology": gw.supported_topology,
                }
            if topo is not None:
                payload["local_domain"] = topo.local_domain
                payload["subnets"] = topo.subnets
            if pve_topo is not None:
                payload["proxmox_cluster"] = {
                    "cluster_name": pve_topo.cluster_name,
                    "quorate": pve_topo.quorate,
                    "nodes": [{"name": n.name, "ip": n.ip, "online": n.online} for n in pve_topo.nodes],
                    "guests": [
                        {
                            "vmid": g.vmid,
                            "type": g.guest_type,
                            "name": g.name,
                            "node": g.node,
                            "status": g.status,
                            "ips": g.ips,
                        }
                        for g in pve_topo.guests
                    ],
                    "templates": [{"vmid": t.vmid, "name": t.name, "node": t.node} for t in pve_topo.templates],
                    "usb_ups_devices": pve_topo.usb_ups_devices,
                }
            click.echo(json.dumps(payload, indent=2))
            return
        console.print(_table(result.devices))
        click.echo(f"{len(result.devices)} devices found among {result.hosts_scanned} addresses in {result.seconds}s.")
        click.echo("Run `clawops setup` to choose which ones to monitor.")

    @main.command("setup")
    @click.option("--network", default=None, help="Range to scan. Default: your own /24.")
    @click.option("--gateway", "use_gateway", is_flag=True, help="Use gateway-assisted topology discovery (e.g. UniFi OS read-only API).")
    @click.option("--proxmox", "use_proxmox", is_flag=True, help="Query one Proxmox node read-only to map all cluster nodes & VMs/LXCs.")
    @click.option("--insecure-tls", is_flag=True, help="Do not verify the certificate of the gateway or Proxmox host the credentials go to.")
    @click.option("--yes", "assume_yes", is_flag=True, help="Monitor every new device found without asking.")
    @click.option("--output", type=click.Path(path_type=Path), default=None,
                  help=f"Config file to create or extend (default: {DEFAULT_CONFIG}).")
    @click.pass_context
    def setup(
        ctx: click.Context,
        network: str | None,
        use_gateway: bool,
        use_proxmox: bool,
        insecure_tls: bool,
        assume_yes: bool,
        output: Path | None,
    ) -> None:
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
        result, _gw, _topo, _pve = _unpack_scan(
            _scan(network, existing=known, use_gateway=use_gateway, use_proxmox=use_proxmox,
                  insecure_tls=insecure_tls, config_path=out, assume_yes=assume_yes)
        )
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
