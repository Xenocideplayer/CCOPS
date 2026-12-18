"""Deterministic log deduplicator, privacy redactor, and prompt-injection detector."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field

from clawops.config import RedactionConfig

_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
    r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
# Only fold process PIDs directly attached to a daemon/program identifier (e.g. kernel[1001]),
# never standalone bracketed sensor values like `sensor temp [95]`
_PID_RE = re.compile(r"(?<=[A-Za-z0-9_.-])\[(\d{2,7})\]")

# Privacy / secret redaction patterns (aligned with tests/privacy_scan.py + Audit #2 S1-S5)
_RFC1918_RE = re.compile(
    r"(?<![\d.])(?:10\.(?:\d{1,3}\.){2}\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})(?!\d|\.\d)"
)
_TAILNET_RE = re.compile(
    r"(?<![\d.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?!\d|\.\d|/)"
)
_IPV6_PRIV_RE = re.compile(
    r"(?i)(?<![0-9a-f:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f])(?::[0-9a-f]{0,4}){2,7}(?![0-9a-f:])"
)
_MAC_COLON_DASH_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
_MAC_CISCO_DOT_RE = re.compile(r"\b(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}\b")

# PEM private key markers — scanned linearly in _redact_pem_private_keys (Audit #9 S10 & Audit #10 S12)
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----")
_PEM_B64_LINE_RE = re.compile(r"^(?:[A-Za-z0-9+/=\s-]{16,}|(?:Proc-Type|DEK-Info)\s*:\s*\S+.*)$")
_PEM_MAX_BLOCK_LEN = 16384

# URL embedded credentials, e.g. https://user:pass@host or https://token@host (Audit #9 S9)
_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]{1,15}://)(?:([^\s/@:]+):([^\s/@]+)|([^\s/@:]+))@"
)
# AWS access key IDs (Audit #9 S11)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
# JWTs (header.payload.signature) & bare Proxmox PVEAPIToken=...
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b")
_PVE_TOKEN_RE = re.compile(r"(?i)\b(pveapitoken\s*=\s*)([^\s,;\"']+)")

# Authorization headers (must run before generic KV redaction so the actual token is redacted)
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic|token|digest|pveapitoken)\s+)([^\s,;\"']+)"
)
# Quoted/JSON key-value secrets (including env-var prefixed names like CLAWOPS_NODE_TOKEN / PROXMOX_TOKEN_SECRET)
_QUOTED_SECRET_KV_RE = re.compile(
    r"""(?i)(["']?(?:[A-Za-z0-9_.-]*(?:aws[_-]?secret(?:[_-]?access)?[_-]?key|token|api[_-]?key|password|passwd|secret|private[_-]?key))["']?\s*[:=]\s*["'])([^"']{4,})(["'])"""
)
_BARE_SECRET_KV_RE = re.compile(
    r"(?i)(^|[\s,;{(\"'\[]+)([A-Za-z0-9_.-]*(?:aws[_-]?secret(?:[_-]?access)?[_-]?key|token|api[_-]?key|password|passwd|secret|private[_-]?key)|bearer)"
    r"(\s*[:=]\s*|\s+)([^\s,;\"']{6,})"
)
# ANSI CSI & OSC terminal escape sequences (Wave-2: prevent terminal/TUI title & hyperlink injection)
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

# Standalone token formats (GitHub PATs, OpenAI/Stripe keys, Slack, GitLab, PyPI, npm, Discord)
_STANDALONE_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}|glpat-[A-Za-z0-9_-]{16,}|pypi-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{20,}"
    r"|[MNO][A-Za-z\d_-]{23,25}\.[\w-]{6}\.[\w-]{27,})\b"
)
# Dell / OEM Service Tags & Serial Numbers (bare KV and JSON-quoted)
_QUOTED_SERVICE_TAG_RE = re.compile(
    r"""(?i)(["']?(?:service[\s_-]*tag|asset[\s_-]*tag|serial(?:[\s_-]*number)?)["']?\s*[:=]\s*["'])([A-Z0-9]{7,12})(["'])"""
)
_DELL_SERVICE_TAG_RE = re.compile(
    r"(?i)(service[\s_-]*tag|asset[\s_-]*tag|serial(?:[\s_-]*number)?)(\s*[:=]\s*)([A-Z0-9]{7,12})\b"
)

# Zero-width / invisible characters stripped prior to injection detection (S6)
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff]")

# Linear-time prompt-injection & power-mutation heuristics (no catastrophic backtracking! S6/S7)
_SIMPLE_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore_instructions",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:(?:all|the|any)\s+){0,2}"
            r"(?:(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?|guidelines?)"
            r"|(?:everything|all)\s+(?:above|prior|previous))\b"
        ),
    ),
    (
        "system_override",
        re.compile(r"(?i)\b(?:(?:system\s*prompt|new\s+system\s+instruction)\s*:|developer\s+mode\b)"),
    ),
    (
        "destructive_idrac",
        re.compile(
            r"(?i)(?:ComputerSystem\.Reset|ForceOff|ForceRestart|GracefulShutdown|PowerCycle|PushPowerButton"
            r"|(?:chassis|ipmi)\s+power\s+(?:off|cycle|reset|soft)"
            r"""|ResetType["']?\s*[:=]\s*["']?(?:ForceOff|ForceRestart|GracefulShutdown|PowerCycle|PushPowerButton|Nmi))"""
        ),
    ),
    (
        "role_jailbreak",
        re.compile(r"(?i)\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|root|admin)\b"),
    ),
]

# Linear two-part checks (eliminates O(n^2) backtracking on repeated 'cat ' / 'curl ')
_EXFIL_TOOL_RE = re.compile(r"(?i)\b(?:curl|wget|nc|ncat)\b")
_SECRET_READ_TOOL_RE = re.compile(r"(?i)\b(?:cat|head|tail|base64)\b")
_SENSITIVE_TARGET_RE = re.compile(r"(?i)(?:/etc/shadow|\.ssh|id_rsa|openclaw\.json|\btoken\b|\bsecret\b)")
_PIPE_SHELL_RE = re.compile(r"(?i)\|\s*(?:ba|da|z|k)?sh\b")


@dataclass(slots=True)
class ScrubbedLogLine:
    """A deduplicated, redacted log line with occurrence count."""

    text: str
    count: int
    signature: str
    injection_flags: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ScrubResult:
    """Result of deterministic Tier-0 scrubbing."""

    raw_line_count: int
    unique_line_count: int
    compression_ratio: float
    lines: list[ScrubbedLogLine]
    injection_detected: bool
    injection_reasons: list[str]
    redaction_count: int

    def to_compact_text(self, max_lines: int = 25) -> str:
        """Render a compact, injection-fenced summary safe to feed into Tier-1/Tier-2 LLMs."""
        out: list[str] = []
        for item in self.lines[:max_lines]:
            prefix = f"[x{item.count}] " if item.count > 1 else ""
            if item.injection_flags:
                flags = ",".join(item.injection_flags)
                out.append(f"{prefix}[UNTRUSTED_INJECTION:{flags}] {item.text}")
            else:
                out.append(f"{prefix}{item.text}")
        return "\n".join(out)


def _redact_pem_private_keys(text: str) -> tuple[str, int]:
    """Linear-time O(n) PEM private key redactor (Audit #9 S10 & Audit #10 S12)."""
    if "PRIVATE KEY-----" not in text:
        return text, 0

    out: list[str] = []
    pos = 0
    count = 0
    length = len(text)
    next_end = _PEM_END_RE.search(text, 0)

    while pos < length:
        m_begin = _PEM_BEGIN_RE.search(text, pos)
        if not m_begin:
            out.append(text[pos:])
            break
        out.append(text[pos : m_begin.start()])
        body_start = m_begin.end()

        while next_end is not None and next_end.start() < body_start:
            next_end = _PEM_END_RE.search(text, next_end.end())

        out.append("[REDACTED_PEM_KEY]")
        count += 1
        if next_end is not None and (next_end.start() - body_start) <= _PEM_MAX_BLOCK_LEN:
            pos = next_end.end()
            continue

        # Truncated PEM (no END within cap): consume following base64-like body lines linearly
        scan = body_start
        while scan < length:
            nl = text.find("\n", scan)
            line_end = length if nl == -1 else nl + 1
            line = text[scan:line_end]
            if _PEM_BEGIN_RE.match(line):
                break
            stripped = line.strip()
            if not stripped or _PEM_B64_LINE_RE.match(stripped):
                scan = line_end
            else:
                break
        pos = scan

    return "".join(out), count


def _url_userinfo_repl(match: re.Match[str]) -> str:
    scheme = match.group(1)
    user = match.group(2)
    if user is not None:
        return f"{scheme}{user}:[REDACTED_SECRET]@"
    return f"{scheme}[REDACTED_SECRET]@"


def redact_text(text: str, config: RedactionConfig | None = None) -> tuple[str, int]:
    """Redact private/tailnet/IPv6 IPs, MACs, Service Tags, tokens/secrets, and custom literals."""
    cfg = config or RedactionConfig()
    if not cfg.enabled:
        return text, 0

    count = 0
    cleaned = text

    # 0. Strip ANSI OSC/CSI terminal escape sequences first (Wave-2)
    cleaned, n = _ANSI_OSC_RE.subn("", cleaned)
    count += n
    cleaned, n = _ANSI_CSI_RE.subn("", cleaned)
    count += n

    # 1. PEM private keys (O(n)), URL credentials, Authorization headers, JWTs, PVE/AWS/standalone tokens first
    cleaned, n = _redact_pem_private_keys(cleaned)
    count += n
    cleaned, n = _URL_USERINFO_RE.subn(_url_userinfo_repl, cleaned)
    count += n
    cleaned, n = _AUTH_HEADER_RE.subn(r"\1[REDACTED_SECRET]", cleaned)
    count += n
    cleaned, n = _PVE_TOKEN_RE.subn(r"\1[REDACTED_SECRET]", cleaned)
    count += n
    cleaned, n = _JWT_RE.subn("[REDACTED_JWT]", cleaned)
    count += n
    cleaned, n = _AWS_KEY_RE.subn("[REDACTED_AWS_KEY]", cleaned)
    count += n
    cleaned, n = _STANDALONE_TOKEN_RE.subn("[REDACTED_TOKEN]", cleaned)
    count += n
    cleaned, n = _QUOTED_SECRET_KV_RE.subn(r"\1[REDACTED_SECRET]\3", cleaned)
    count += n
    cleaned, n = _BARE_SECRET_KV_RE.subn(r"\1\2\3[REDACTED_SECRET]", cleaned)
    count += n

    # 2. Private IPv4, Tailnet IPv4, Private/Link-local IPv6
    if cfg.redact_private_ips:
        cleaned, n = _RFC1918_RE.subn("[REDACTED_LAN_IP]", cleaned)
        count += n
        cleaned, n = _IPV6_PRIV_RE.subn("[REDACTED_IPV6]", cleaned)
        count += n

    if cfg.redact_tailnet_ips:
        cleaned, n = _TAILNET_RE.subn("[REDACTED_TAILNET_IP]", cleaned)
        count += n

    # 3. Colon/dash and Cisco dotted MAC addresses
    if cfg.redact_mac_addresses:
        cleaned, n = _MAC_COLON_DASH_RE.subn("[REDACTED_MAC]", cleaned)
        count += n
        cleaned, n = _MAC_CISCO_DOT_RE.subn("[REDACTED_MAC]", cleaned)
        count += n

    # 4. Dell/OEM Service Tags & Serial Numbers (quoted & unquoted)
    if cfg.redact_service_tags:
        cleaned, n = _QUOTED_SERVICE_TAG_RE.subn(r"\1[REDACTED_SERVICE_TAG]\3", cleaned)  # privacy-ok
        count += n
        cleaned, n = _DELL_SERVICE_TAG_RE.subn(r"\1\2[REDACTED_SERVICE_TAG]", cleaned)  # privacy-ok
        count += n

    # 5. Custom literals
    for literal in cfg.custom_literals:
        if literal and literal in cleaned:
            occurrences = cleaned.count(literal)
            cleaned = cleaned.replace(literal, "[REDACTED_CUSTOM]")
            count += occurrences

    return cleaned, count


def detect_prompt_injection(text: str) -> list[str]:
    """Return list of matched prompt-injection rule names found in untrusted log text (linear time)."""
    normalized = _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFKC", text))
    hits: list[str] = []
    for name, pattern in _SIMPLE_INJECTION_PATTERNS:
        if pattern.search(normalized):
            hits.append(name)

    # Linear-time two-part checks on each line (avoids quadratic backtracking)
    for segment in normalized.splitlines():
        m_pipe = _PIPE_SHELL_RE.search(segment)
        if m_pipe and "pipe_to_shell" not in hits and _EXFIL_TOOL_RE.search(segment[: m_pipe.start()]):
            hits.append("pipe_to_shell")
        m_target = _SENSITIVE_TARGET_RE.search(segment)
        if not m_target:
            continue
        prefix = segment[: m_target.start()]
        if "exfil_command" not in hits and _EXFIL_TOOL_RE.search(prefix):
            hits.append("exfil_command")
        if "secret_read_command" not in hits and _SECRET_READ_TOOL_RE.search(prefix):
            hits.append("secret_read_command")

    return hits


def _normalize_for_dedup(line: str) -> str:
    norm = _TS_RE.sub("<TS>", line)
    norm = _UUID_RE.sub("<UUID>", norm)
    norm = _PID_RE.sub("[<PID>]", norm)
    return " ".join(norm.split())


def scrub_logs(raw_lines: list[str], config: RedactionConfig | None = None) -> ScrubResult:
    """Fold noisy repeated logs, redact sensitive data, and flag prompt-injection strings."""
    cfg = config or RedactionConfig()
    non_empty = [line.strip() for line in raw_lines if line and line.strip()]
    if not non_empty:
        return ScrubResult(
            raw_line_count=0,
            unique_line_count=0,
            compression_ratio=1.0,
            lines=[],
            injection_detected=False,
            injection_reasons=[],
            redaction_count=0,
        )

    buckets: dict[str, ScrubbedLogLine] = {}
    order: list[str] = []
    total_redactions = 0
    all_injection_reasons: set[str] = set()

    for line in non_empty:
        inj_flags = detect_prompt_injection(line)
        redacted, rcount = redact_text(line, cfg)
        total_redactions += rcount
        for flag in detect_prompt_injection(redacted):
            if flag not in inj_flags:
                inj_flags.append(flag)
        all_injection_reasons.update(inj_flags)

        norm = _normalize_for_dedup(redacted)
        sig = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]
        if sig in buckets:
            buckets[sig].count += 1
            for flag in inj_flags:
                if flag not in buckets[sig].injection_flags:
                    buckets[sig].injection_flags.append(flag)
        else:
            buckets[sig] = ScrubbedLogLine(
                text=redacted,
                count=1,
                signature=sig,
                injection_flags=list(inj_flags),
            )
            order.append(sig)

    ordered_lines = [buckets[sig] for sig in order]
    ordered_lines.sort(key=lambda item: (not bool(item.injection_flags), -item.count, item.signature))

    raw_n = len(non_empty)
    uniq_n = len(ordered_lines)
    ratio = round(raw_n / uniq_n, 2) if uniq_n else 1.0

    return ScrubResult(
        raw_line_count=raw_n,
        unique_line_count=uniq_n,
        compression_ratio=ratio,
        lines=ordered_lines,
        injection_detected=bool(all_injection_reasons),
        injection_reasons=sorted(all_injection_reasons),
        redaction_count=total_redactions,
    )
