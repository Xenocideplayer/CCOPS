"""Typed configuration loader for ClawOps / CCOPS."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import ConfigDict, ValidationError, BaseModel, Field, field_validator, model_validator

_SAFE_PATH_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ROOT = Path(__file__).resolve().parent.parent      # the install folder: default policy files are found here, never in the working directory
_TAILNETS = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))  # privacy-ok
_SAFE_TEMPLATE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")


class _Strict(BaseModel):
    """Every section refuses keys it does not know: a misspelt setting (`verify_TLS`) must not be dropped in silence."""

    model_config = ConfigDict(extra="forbid")


class ProxmoxTargetConfig(_Strict):
    """Configuration for a Proxmox VE node (e.g., Dell R730)."""

    name: str
    url: str
    token_id_env: str = "PROXMOX_TOKEN_ID"
    token_secret_env: str = "PROXMOX_TOKEN_SECRET"
    node: str = "pve1"
    verify_tls: bool = False
    check_zfs: bool = True
    check_updates: bool = True
    canary_service_url: str | None = None

    @field_validator("canary_service_url")
    @classmethod
    def _canary_url(cls, value: str | None) -> str | None:
        return None if value is None else _checked_url(value)
    # Opt-in allowlisted Proxmox OS template map (e.g. {"debian-12": 9000, "ubuntu-24.04": 9001})
    allowed_os_templates: dict[str, int] = Field(default_factory=dict)
    clone_vmid_min: int = 200
    clone_vmid_max: int = 299

    @field_validator("node")
    @classmethod
    def _validate_node(cls, value: str) -> str:
        clean = value.strip()
        if not _SAFE_PATH_SEG_RE.match(clean) or ".." in clean:
            raise ValueError("Invalid Proxmox node name")
        return clean

    @field_validator("allowed_os_templates")
    @classmethod
    def _validate_os_templates(cls, value: dict[str, int]) -> dict[str, int]:
        cleaned: dict[str, int] = {}
        for name, tid in value.items():
            key = name.strip().lower()
            if not _SAFE_TEMPLATE_NAME_RE.match(key) or ".." in key:
                raise ValueError("Invalid OS template name")
            if not (9000 <= int(tid) <= 9999):
                raise ValueError(
                    f"OS template ID must be in dedicated template range 9000-9999 (got {tid})"
                )
            cleaned[key] = int(tid)
        return cleaned

    @model_validator(mode="after")
    def _validate_clone_vmid_bounds(self) -> ProxmoxTargetConfig:
        if self.clone_vmid_min < 200 or self.clone_vmid_max < self.clone_vmid_min or self.clone_vmid_max >= 9000:
            raise ValueError(
                f"clone_vmid bounds must satisfy 200 <= min ({self.clone_vmid_min}) <= max ({self.clone_vmid_max}) < 9000"
            )
        return self

    @field_validator("token_id_env", "token_secret_env")
    @classmethod
    def _credential_variable_names(cls, value: str) -> str:
        return _credential_variable(value)

    @field_validator("url")
    @classmethod
    def _checked_address(cls, value: str) -> str:
        return _checked_url(value)

class IdracTargetConfig(_Strict):
    """Configuration for a read-only multi-vendor BMC target (Redfish or IPMI v2.0)."""

    name: str
    transport: Literal["redfish", "ipmi"] = "redfish"
    vendor: Literal["auto", "dell", "hpe", "supermicro", "lenovo", "openbmc"] = "auto"
    url: str = ""
    ipmitool_host: str | None = None
    username_env: str = "BMC_USER"
    password_env: str = "BMC_PASS"
    verify_tls: bool = False
    temp_warn_c: float = 75.0
    temp_crit_c: float = 85.0

    @field_validator("username_env", "password_env")
    @classmethod
    def _credential_variable_names(cls, value: str) -> str:
        return _credential_variable(value)

    @field_validator("url")
    @classmethod
    def _checked_address(cls, value: str) -> str:
        return _checked_url(value, allow_empty=True)

class UnifiTargetConfig(_Strict):
    """Configuration for a UniFi Controller with Dual-WAN telemetry."""

    name: str = "unifi-gateway"
    url: str
    api_key_env: str = "UNIFI_API_KEY"
    site: str = "default"
    verify_tls: bool = False
    wan1_name: str = "WAN1"
    wan2_name: str = "WAN2"
    max_latency_ms: float = 80.0
    max_packet_loss_pct: float = 2.0

    @field_validator("site")
    @classmethod
    def _validate_site(cls, value: str) -> str:
        clean = value.strip()
        if not _SAFE_PATH_SEG_RE.match(clean) or ".." in clean:
            raise ValueError("Invalid UniFi site name")
        return clean

    @field_validator("api_key_env")
    @classmethod
    def _credential_variable_names(cls, value: str) -> str:
        return _credential_variable(value)

    @field_validator("url")
    @classmethod
    def _checked_address(cls, value: str) -> str:
        return _checked_url(value)

class HeadscaleTargetConfig(_Strict):
    """Configuration for read-only Headscale control-plane monitoring."""

    name: str = "headscale-mesh"
    url: str
    api_key_env: str = "HEADSCALE_API_KEY"
    verify_tls: bool = False
    key_expiry_warn_days: int = 7

    @field_validator("api_key_env")
    @classmethod
    def _credential_variable_names(cls, value: str) -> str:
        return _credential_variable(value)

    @field_validator("url")
    @classmethod
    def _checked_address(cls, value: str) -> str:
        return _checked_url(value)


def _checked_url(value: str, *, allow_empty: bool = False) -> str:
    """http(s) with a host and no user:password@ (credentials belong in the *_env variables, never in the address)."""
    clean = (value or "").strip()
    if allow_empty and not clean:
        return clean
    try:
        parts = urlsplit(clean)
        ok = parts.scheme in ("http", "https") and bool(parts.hostname) and parts.username is None and parts.password is None
        if parts.port == 0 or any(c.isspace() for c in (parts.hostname or "")):
            ok = False
    except ValueError:
        ok = False
    if not ok:
        raise ValueError("url must be http:// or https:// with a host, and no user:password@")
    return clean


_RESERVED_ENV = {"CLAWOPS_NODE_TOKEN", "CLAWOPS_DISCORD_WEBHOOK", "CLAWOPS_CONFIG"}
_LEGACY_ENV = {"PROXMOX_TOKEN_ID", "PROXMOX_TOKEN_SECRET", "BMC_USER", "BMC_PASS", "UNIFI_API_KEY", "HEADSCALE_API_KEY"}


def _credential_variable(value: str, *, allow_shared: bool = False) -> str:
    """A credential is read from a variable made for it and sent to a machine: so it may never be ANTHROPIC_API_KEY,
    GITHUB_TOKEN, the Discord webhook or a shared node token, however the entry came to be written."""
    clean = value.strip()
    if clean in _LEGACY_ENV or (allow_shared and clean == "CLAWOPS_NODE_TOKEN"):
        return clean
    if clean.upper() in _RESERVED_ENV or clean.upper().startswith("CLAWOPS_NODE_"):      # Windows ignores case
        raise ValueError("that variable is shared or reserved; use one made for this one target, named CLAWOPS_<something>")
    if os.environ.get("CLAWOPS_ALLOW_ANY_ENV") == "1" and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", clean):
        return clean       # the operator's own choice, made in the environment, which a config file cannot set
    if not re.fullmatch(r"CLAWOPS_[A-Z0-9_]{1,56}", clean):
        raise ValueError("this must be a variable named CLAWOPS_<something> made for this one target "
                         "(to keep older names, start clawops with CLAWOPS_ALLOW_ANY_ENV=1)")
    return clean


class RemoteNodeConfig(_Strict):
    """Configuration for a remote Linux/VPS host running clawops-node over Headscale."""

    name: str
    url: str
    token_env: str = "CLAWOPS_NODE_TOKEN"
    maintenance_token_env: str = ""        # for `clawops cleanup` and the GUI dry-run check, if the node has a separate one
    verify_tls: bool = False
    # The maintenance token can authorise live changes, so it is only sent over verified TLS or to a loopback or tailnet
    # address. This lets it go over plain http or unverified https as well.
    allow_insecure_maintenance: bool = False
    allowlisted_services: list[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _safe_name(cls, value: str) -> str:
        clean = value.strip()
        if not _SAFE_PATH_SEG_RE.match(clean) or ".." in clean:
            raise ValueError("Invalid target name")
        return clean

    @field_validator("token_env")
    @classmethod
    def _own_token_variable(cls, value: str) -> str:
        # CLAWOPS_NODE_TOKEN stays valid because it is the documented default for a single node you set up by hand;
        # discovery never generates it.
        return _credential_variable(value, allow_shared=True)

    @field_validator("maintenance_token_env")
    @classmethod
    def _own_maintenance_variable(cls, value: str) -> str:
        return _credential_variable(value) if value.strip() else ""

    @field_validator("url")
    @classmethod
    def _plain_http_url(cls, value: str) -> str:
        return _checked_url(value)

    @model_validator(mode="after")
    def _separate_tokens(self) -> RemoteNodeConfig:
        # Windows ignores case in variable names, so two spellings are one variable there.
        if self.maintenance_token_env and self.maintenance_token_env.upper() == self.token_env.upper():
            raise ValueError("maintenance_token_env must be a different variable from token_env")
        return self

    def maintenance_channel_is_private(self) -> bool:
        """True when a token sent to this node cannot be read on the way: verified TLS, or a loopback or tailnet (100.64.0.0/10,
        Tailscale IPv6) address. A tailnet *name* does not count, because nothing here proves where it resolves."""
        parts = urlsplit(self.url)
        if parts.scheme == "https" and self.verify_tls:
            return True
        host = (parts.hostname or "").lower()
        if host == "localhost":
            return True
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        return addr.is_loopback or any(addr in net for net in _TAILNETS if net.version == addr.version)


class WorkstationTargetConfig(_Strict):
    """Configuration for local read-only Linux workstation health probing."""

    enabled: bool = True
    name: str = "local-workstation"
    disk_warn_pct: float = 85.0
    disk_crit_pct: float = 95.0
    temp_warn_c: float = 85.0
    temp_crit_c: float = 95.0
    journal_window_minutes: int = 15
    check_smart: bool = False


class OsInfoConfig(_Strict):
    """Opt-in extra facts about the machine ClawOps runs on (any OS). See clawops/osinfo."""

    enabled: bool = False
    name: str = "this-host"
    disk_warn_pct: float = Field(default=85.0, ge=1.0, le=100.0)
    disk_crit_pct: float = Field(default=95.0, ge=1.0, le=100.0)
    mem_warn_pct: float = Field(default=92.0, ge=1.0, le=100.0)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        clean = value.strip()
        if not _SAFE_PATH_SEG_RE.match(clean) or ".." in clean:
            raise ValueError("Invalid target name")
        return clean

    @model_validator(mode="after")
    def _thresholds_in_order(self) -> OsInfoConfig:
        if self.disk_warn_pct > self.disk_crit_pct:
            raise ValueError("disk_warn_pct must not be higher than disk_crit_pct")
        return self


class GenericProbeConfig(_Strict):
    """One read-only reachability check: a TCP connect or an unauthenticated HTTP(S) GET."""

    kind: Literal["tcp", "http"]
    port: int | None = Field(default=None, ge=1, le=65535)
    url: str | None = None
    required: bool = True
    verify_tls: bool = False
    timeout_s: float = Field(default=3.0, ge=0.2, le=10.0)

    @model_validator(mode="after")
    def _validate_shape(self) -> GenericProbeConfig:
        if self.kind == "tcp":
            if self.port is None:
                raise ValueError("a tcp probe needs a port")
            if self.url is not None:
                raise ValueError("a tcp probe takes a port, not a url")
        else:
            if not self.url:
                raise ValueError("an http probe needs an http:// or https:// url")
            self.url = _checked_url(self.url)
            if self.port is not None:
                raise ValueError("an http probe takes a url, not a port")
        return self


class GenericTargetConfig(_Strict):
    """Any device on the network that has no dedicated adapter (NAS, Raspberry Pi, router, mini PC, ...).

    Health comes only from read-only reachability probes. No credentials are used or stored.
    """

    name: str
    host: str
    kind: str = "device"
    probes: list[GenericProbeConfig] = Field(min_length=1, max_length=8)
    latency_warn_ms: float = Field(default=800.0, ge=1.0, le=60000.0)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        clean = value.strip()
        if not _SAFE_PATH_SEG_RE.match(clean) or ".." in clean:
            raise ValueError("Invalid target name")
        return clean

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        clean = value.strip()
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$", clean):
            raise ValueError("Invalid host")
        return clean

    @field_validator("kind")
    @classmethod
    def _validate_kind(cls, value: str) -> str:
        clean = " ".join(value.split())[:40]
        return clean or "device"


class UpsTargetConfig(_Strict):
    """Opt-in NUT (`upsc`) UPS power monitoring & OpenShell lockdown trigger (P1-1)."""

    enabled: bool = False
    name: str = "rack-ups"
    ups_spec: str = "ups@localhost"
    lockdown_sandbox: str | None = None
    lockdown_policy_path: Path = _ROOT / "openshell/policy-wan2-lockdown.yaml"


class StorageProbeConfig(_Strict):
    """Opt-in read-only PERC/MegaRAID (`perccli`) & NVMe/SATA SMART (`smartctl`) probes (P1-2)."""

    enabled: bool = False
    name: str = "local-storage"
    check_perccli: bool = False
    perccli_bin: Literal["perccli", "perccli64", "storcli", "storcli64"] = "perccli"
    smart_devices: list[str] = Field(default_factory=list)


class OllamaTierConfig(_Strict):
    """Configuration for local Ollama inference tiers (CPU Tier-1 + GPU Tier-2)."""

    url: str = "http://127.0.0.1:11434"

    @field_validator("url")
    @classmethod
    def _ollama_url(cls, value: str) -> str:
        return _checked_url(value)

    tier1_model: str = "qwen2.5:1.5b"
    tier1_num_gpu: int = 0
    tier1_num_thread: int = 4
    tier1_num_ctx: int = Field(default=8192, ge=2048, le=131072)
    tier1_keep_alive: str = "60s"
    tier1_timeout_s: float = 25.0
    gatekeeper_model: str = "qwen2.5:3b"
    gatekeeper_num_gpu: int = 0
    gatekeeper_num_ctx: int = Field(default=8192, ge=2048, le=131072)
    gatekeeper_keep_alive: str = "60s"
    gatekeeper_timeout_s: float = 20.0
    tier2_model: str = "qwen2.5:14b"
    tier2_num_ctx: int = Field(default=16384, ge=2048, le=131072)
    tier2_keep_alive: str = "5m"


class PolicyGatingConfig(_Strict):
    """Safety, Dual-WAN & UPS power gating rules."""

    allowlisted_mutable_targets: list[str] = Field(default_factory=lambda: ["canary-app"])
    defer_updates_on_backup_wan: bool = True
    defer_updates_on_ups_battery: bool = True
    canary_verify_seconds: float = 3.0
    auto_rollback_on_verify_failure: bool = True


class SelfUpdateConfig(_Strict):
    """Atomic in-place self-updater settings."""

    repo_url: str = ""
    branch: str = "main"
    install_root: Path = Field(
        default_factory=lambda: Path.home() / ".local" / "share" / "clawops"
    )
    policy_path: Path = _ROOT / "openshell/policy.yaml"
    health_check_timeout_s: float = 30.0
    keep_releases: int = 3
    require_primary_wan: bool = True


class StorageConfig(_Strict):
    """Local-only SQLite WAL + rotating JSONL settings."""

    data_dir: Path = Field(default_factory=lambda: Path.home() / ".local" / "state" / "clawops")
    retention_days: int = Field(default=14, ge=1, le=3650)          # 0 or negative would delete the audit trail
    max_jsonl_bytes: int = Field(default=10 * 1024 * 1024, ge=64 * 1024)
    max_jsonl_backups: int = Field(default=7, ge=1, le=100)


class RedactionConfig(_Strict):
    """Privacy redaction rules applied before any LLM or external notification."""

    enabled: bool = True
    redact_private_ips: bool = True
    redact_tailnet_ips: bool = True
    redact_mac_addresses: bool = True
    redact_service_tags: bool = True
    custom_literals: list[str] = Field(default_factory=list)


class ClawOpsConfig(_Strict):
    """Root ClawOps configuration."""

    # A misspelt section name (`remote_node:`) would otherwise be dropped without a word, and that machine never watched.
    model_config = ConfigDict(extra="forbid")

    mode: Literal["live"] = "live"
    poll_interval_seconds: int = 15
    proxmox_targets: list[ProxmoxTargetConfig] = Field(default_factory=list)
    idrac_targets: list[IdracTargetConfig] = Field(default_factory=list)
    unifi: UnifiTargetConfig | None = None
    headscale: HeadscaleTargetConfig | None = None
    remote_nodes: list[RemoteNodeConfig] = Field(default_factory=list)
    generic_targets: list[GenericTargetConfig] = Field(default_factory=list)
    workstation: WorkstationTargetConfig = Field(default_factory=WorkstationTargetConfig)
    os_info: OsInfoConfig = Field(default_factory=OsInfoConfig)
    ups: UpsTargetConfig = Field(default_factory=UpsTargetConfig)
    storage_probe: StorageProbeConfig = Field(default_factory=StorageProbeConfig)
    ollama: OllamaTierConfig = Field(default_factory=OllamaTierConfig)
    gating: PolicyGatingConfig = Field(default_factory=PolicyGatingConfig)
    self_update: SelfUpdateConfig = Field(default_factory=SelfUpdateConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    discord_webhook_env: str = "CLAWOPS_DISCORD_WEBHOOK"

    @model_validator(mode="after")
    def _names_are_free(self) -> ClawOpsConfig:
        # The store keeps one latest row per target name and the alert cooldown is kept per name, so two targets with one
        # name would hide each other (a Proxmox host and its BMC both called "r730": only one would ever be shown).
        names = [t.name for t in (*self.proxmox_targets, *self.idrac_targets, *self.generic_targets,
                                  *self.remote_nodes)]
        if self.workstation.enabled:
            names.append(self.workstation.name)
        if self.os_info.enabled:
            names.append(self.os_info.name)
        for single in (self.unifi, self.headscale):
            if single is not None:
                names.append(single.name)
        for optional in (self.ups, self.storage_probe):
            if optional.enabled:
                names.append(optional.name)
        seen: set[str] = set()
        for name in (n.strip() for n in names):      # the collector strips names too, so "rack " and "rack" are one target
            if name in seen:
                raise ValueError("two targets have the same name; every target needs its own (for example r730-pve and r730-bmc)")
            seen.add(name)
        read_vars = {n.token_env.upper() for n in self.remote_nodes}
        if any(n.maintenance_token_env and n.maintenance_token_env.upper() in read_vars for n in self.remote_nodes):
            raise ValueError("a remote node's maintenance_token_env is another node's token_env; use a separate variable")
        return self

    @field_validator("mode", mode="before")
    @classmethod
    def _legacy_mode(cls, value: object) -> object:
        # "mock" and "hybrid" never changed behaviour; accept old files but there is no simulated mode any more.
        if value in ("mock", "hybrid"):
            logging.getLogger("clawops.config").warning("config mode %r is obsolete; treating it as 'live'", value)
            return "live"
        return value

    @field_validator("poll_interval_seconds")
    @classmethod
    def _validate_poll_interval(cls, value: int) -> int:
        if value < 2 or value > 86400:
            raise ValueError("poll_interval_seconds must be between 2 and 86400")
        return value

    def configured_target_names(self) -> list[str] | None:
        """Names a plan may target. None when nothing is configured (the plan verifier then says `targets_unverified`)."""
        names = [t.name for t in (*self.proxmox_targets, *self.idrac_targets, *self.generic_targets, *self.remote_nodes)]
        names += [t.node for t in self.proxmox_targets]
        names += [t.name for t in (self.unifi, self.headscale) if t is not None]
        names += [t.name for t in (self.workstation, self.os_info, self.ups, self.storage_probe) if t.enabled]
        if not names:
            return None
        return [n.strip() for n in names] + list(self.gating.allowlisted_mutable_targets)

    def is_mutable_allowed(self, target_id: str) -> bool:
        """Return True only if target_id is explicitly allowlisted for mutations."""
        return target_id in set(self.gating.allowlisted_mutable_targets)


class ConfigMissingError(FileNotFoundError):
    """No configuration was found. The live software never falls back to made-up targets."""


class ConfigInvalidError(ConfigMissingError):
    """The configuration could not be read or is wrong. The message names fields and line numbers, never values,
    because the value may be a secret someone pasted into the wrong place."""


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses a repeated key: the later one would silently win (a second `redaction:` block could
    turn redaction off without anyone noticing)."""

    def construct_mapping(self, node, deep=False):  # type: ignore[no-untyped-def]
        seen = set()
        for key_node, _ in node.value:
            try:
                key = self.construct_object(key_node, deep=True)
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(key, (str, int, float, bool, type(None))):
                raise yaml.constructor.ConstructorError(None, None, "a setting name must be a plain word", key_node.start_mark)
            if isinstance(key, (str, int)) and key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"duplicate key at line {key_node.start_mark.line + 1}", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep)


def _safe_key(part: object) -> str:
    """A config key for an error message. Setting names are lower-case words; anything else (a token pasted as a key) is never echoed back."""
    text = str(part)
    return text if re.fullmatch(r"[a-z][a-z0-9_]{0,31}|[0-9]{1,4}", text) else "<key>"


DEFAULT_CONFIG_PATH = Path("config/clawops.local.yaml")


def load_config(path: str | Path | None = None) -> ClawOpsConfig:
    """Load ClawOpsConfig from --config, CLAWOPS_CONFIG, or config/clawops.local.yaml.

    There is no built-in sample fleet: with no config the caller is told to run `clawops setup`.
    """
    resolved = path or os.environ.get("CLAWOPS_CONFIG")
    if not resolved and DEFAULT_CONFIG_PATH.exists():
        resolved = DEFAULT_CONFIG_PATH
    if not resolved:
        raise ConfigMissingError(
            "No configuration found. Run `clawops setup` to detect your devices and create "
            f"{DEFAULT_CONFIG_PATH}, or pass --config FILE. (`clawops gui --demo` shows a fake fleet.)"
        )

    cfg_path = Path(resolved).expanduser()
    from_cwd = not path and not os.environ.get("CLAWOPS_CONFIG")
    if from_cwd and cfg_path.exists() and Path.cwd().resolve() != _ROOT.resolve():
        import sys as _sys
        print(f"clawops: using the config in the current folder ({cfg_path.resolve()}). Run clawops from a folder you trust, "
              "or pass --config FILE.", file=_sys.stderr)
    if not cfg_path.exists():
        raise ConfigMissingError(f"ClawOps config not found: {cfg_path}")

    try:
        raw = yaml.load(cfg_path.read_text(encoding="utf-8"), Loader=_StrictLoader) or {}   # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
        where = f" near line {mark.line + 1}" if mark is not None else ""
        extra = f" ({exc.problem})" if getattr(exc, "problem", None) and "duplicate key" in str(exc.problem) else ""
        raise ConfigInvalidError(f"The config file is not valid YAML{where}{extra}: {cfg_path}") from None
    except (UnicodeDecodeError, OSError):
        raise ConfigInvalidError(f"The config file could not be read as UTF-8 text: {cfg_path}") from None
    except (TypeError, ValueError, RecursionError):        # an impossible date, an unhashable key, nesting that is too deep
        raise ConfigInvalidError(f"The config file is not valid YAML: {cfg_path}") from None
    if not isinstance(raw, dict):
        raise ConfigInvalidError(f"The config file must be a mapping of settings: {cfg_path}")
    try:
        cfg = ClawOpsConfig.model_validate(raw)
        from clawops import store as _store
        _store.set_default_redaction(cfg.redaction)
        return cfg
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(_safe_key(x) for x in e['loc'])}: {e['msg']}" for e in exc.errors(include_input=False, include_url=False))
        raise ConfigInvalidError(f"The config has problems ({cfg_path}): {problems[:1500]}") from None
