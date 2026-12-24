"""Deterministic log deduplicator, privacy redactor, and prompt-injection detector."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field

from clawops.config import RedactionConfig
from clawops.osinfo.textsafe import is_invisible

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

# PEM / PGP private key markers — scanned linearly in _redact_pem_private_keys (Audit #9 S10, #10 S12, #12 S16)
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,32}PRIVATE KEY(?: BLOCK)?-----")
_PEM_B64_LINE_RE = re.compile(r"^(?:[A-Za-z0-9+/=\s-]{16,}|(?:Proc-Type|DEK-Info)\s*:\s*\S+.*)$")
_PEM_MAX_BLOCK_LEN = 16384

# URL embedded credentials, e.g. https://user:pass@host, redis://:pass@host, or https://token@host (Audit #9 S9, #12 S15)
_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]{1,15}://)(?:([^\s/@:]*):([^\s/@]+)|([^\s/@:]+))@"
)
# URL query string & fragment secrets (Audit #12 S13; prefix is anchored by [?&#], suffix is bounded: no quadratic backtracking)
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&#](?:key|[A-Za-z0-9_.-]*(?:token|api[_-]?key|apikey|password|passwd|pwd|(?<![A-Za-z])pass|secret|auth|sig(?:nature)?|credential|passphrase)[A-Za-z0-9_.-]{0,256})=)([^&\s#\"']+)"
)
# Discord & Slack incoming webhook URLs (Audit #12 S16)
_WEBHOOK_URL_RE = re.compile(
    r"https://(?:(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[^\s\"']+|hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9_-]+)"
)
# AWS access key IDs (Audit #9 S11)
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")
# JWTs (header.payload.signature), Proxmox PVEAPIToken / PVEAuthCookie, SNMP community (Audit #12 S16)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b")
_PVE_TOKEN_RE = re.compile(r"(?i)\b((?:pveapitoken|pveauthcookie)\s*=\s*)([^\s,;\"']+)")
_SNMP_COMMUNITY_RE = re.compile(r"(?i)(\bsnmp-server\s+community\s+)([^\s\"']+)")

# Authorization & Cookie headers (must run before generic KV redaction so the actual token is redacted)
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization\\?[\"']?\s*[:=]\s*\\?[\"']?(?:bearer|basic|token|pveapitoken)\s+)([^\s,;\"']+)"
)
# Digest parameters are quoted themselves, so everything to the end of the line goes
_AUTH_DIGEST_RE = re.compile(r"(?i)\b(authorization\\?[\"']?\s*[:=]\s*\\?[\"']?digest\s+)([^\n]+)")
# Any other scheme, or none: everything up to the end of the line or the closing quote. A scheme word is kept only when it
# is a known one, because an unknown first word may be the credential itself.
_AUTH_HEADER_BARE_RE = re.compile(
    r"(?i)\b(authorization\\?[\"']?\s*:\s*\\?[\"']?)(?!(?:bearer|basic|token|digest|pveapitoken)\s)(?!\[REDACTED)"
    r"((?:apikey|api-key|negotiate|ntlm|oauth|ssws|splunk|hawk|aws4-hmac-sha256)[ ]+)?([^\n\"']{6,})"
)
_COOKIE_HEADER_LINE_RE = re.compile(r"(?i)\b((?:set-)?cookie\s*:\s*)([^\n]+)")
_COOKIE_PAIR_RE = re.compile(r"([A-Za-z0-9_.-]{1,64}\s*=\s*)([^\s;,\"']+)")
# Secret key name alternatives shared across quoted, escaped-JSON, URL-encoded, and bare KV matchers
_SECRET_KEY_ALT = (
    r"(?:aws[_-]?secret(?:[_-]?access)?[_-]?key|secret[_-]?key|access[_-]?key|private[_-]?key"
    r"|api[_-]?key|apikey|passphrase|credential|password|passwd|pwd|(?<![A-Za-z])pass|token|secret|psk|preshared[_-]?key)"
)
_SECRET_KEY_SUFFIX = (
    r"(?:[_-](?!env\b|count\b|len\b|length\b|type\b|file\b|path\b|name\b|url\b"
    r"|header\b|scheme\b|format\b|hint\b|status\b|state\b|policy\b)[A-Za-z0-9]{1,24})?"
    r"(?![_-]?env\b)"
)
# XML element secrets like <password>...</password> (Audit #12 S15)
_XML_SECRET_TAG_RE = re.compile(
    r"(?i)(<(?:password|passwd|pwd|secret|token|api[_-]?key|credential|passphrase|private[_-]?key)\b[^>]{0,120}>)"
    r"([^<]{2,})"
    r"(</(?:password|passwd|pwd|secret|token|api[_-]?key|credential|passphrase|private[_-]?key)>)"
)
# Escaped JSON secrets like {\"password\":\"...\"} (Audit #12 S15; anchored at the key start for O(n))
_ESCAPED_JSON_SECRET_KV_RE = re.compile(
    rf'(?i)(\\"[A-Za-z0-9_.-]*{_SECRET_KEY_ALT}{_SECRET_KEY_SUFFIX}\\"\s*:\s*\\")((?!\[REDACTED)[^"\\]{{3,}})(\\")'
)
# URL-encoded KV secrets like password%3Dsecret or token%3dsecret (anchored at the key start for O(n))
_URL_ENCODED_SECRET_KV_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]*{_SECRET_KEY_ALT}{_SECRET_KEY_SUFFIX}%3[dD])([^&\s#\"']{{4,}})"
)
# Quoted/JSON key-value secrets (separate double/single quote patterns so mixed quotes like "p@ss'word" stay O(n))
_QUOTED_SECRET_KV_DQ_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_.-])(["']?[A-Za-z0-9_.-]*{_SECRET_KEY_ALT}{_SECRET_KEY_SUFFIX}["']?\s*[:=]\s*")((?!\[REDACTED)[^"\n]{{3,}})(")"""
)
_QUOTED_SECRET_KV_SQ_RE = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_.-])(["']?[A-Za-z0-9_.-]*{_SECRET_KEY_ALT}{_SECRET_KEY_SUFFIX}["']?\s*[:=]\s*')((?!\[REDACTED)[^'\n]{{3,}})(')"""
)
_QUOTED_SECRET_KV_RE = _QUOTED_SECRET_KV_DQ_RE
_BARE_SECRET_KV_RE = re.compile(
    rf"(?i)(^|[\s,;{{(\"'\\[])([A-Za-z0-9_.-]*{_SECRET_KEY_ALT}{_SECRET_KEY_SUFFIX}|bearer)"
    r"(\s*[:=]\s*|\s+)"
    # In `token secret: <value>` the word after `token` is another key, not the value: leave it for the next match.
    rf"(?!{_SECRET_KEY_ALT}(?:[:=]\s|\s+[:=]|\s+[^\s,;\"']{{6,}}))"
    r"((?!\[REDACTED)[^\s,;\"']{6,})"
)
# Cyrillic homoglyph fold table applied only when Cyrillic chars appear (prevents lookalike key bypasses)
_CYRILLIC_FOLD = str.maketrans(
    "аеорсухіктАЕОРСУХІКТ",
    "aeopcyxiktAEOPCYXIKT",
)
_CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")
# Linear-time per-tool CLI credential redactors (Audit #12 S14; checked per-line only when tool name is present)
_CLI_TOOL_RULES: tuple[tuple[tuple[str, ...], re.Pattern[str], str], ...] = (
    (("ipmitool",), re.compile(r"(?<![A-Za-z0-9_-])(-P\s*|--password(?:\s+|=))(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1[REDACTED_SECRET]"),
    (("racadm",), re.compile(r"(?<![A-Za-z0-9_-])(-p\s*|--password(?:\s+|=))(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1[REDACTED_SECRET]"),
    (("sshpass",), re.compile(r"(?<![A-Za-z0-9_-])(-p\s*|--password(?:\s+|=))(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1[REDACTED_SECRET]"),
    (("mysql", "mysqldump", "mariadb"), re.compile(r"(?<![A-Za-z0-9_-])(-p|--password=)(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1[REDACTED_SECRET]"),
    (("curl",), re.compile(r"""(?<![A-Za-z0-9_-])((?:-u|--user)(?:\s+|=)"[^":\n]+:)[^"\n]*(")"""), r"\1[REDACTED_SECRET]\2"),
    (("curl",), re.compile(r"""(?<![A-Za-z0-9_-])((?:-u|--user)(?:\s+|=)'[^':\n]+:)[^'\n]*(')"""), r"\1[REDACTED_SECRET]\2"),
    (("curl",), re.compile(r"(?<![A-Za-z0-9_-])((?:-u|--user)(?:\s+|=)[^\s:\"']+:)(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1[REDACTED_SECRET]"),
    (("ldapsearch", "ldapmodify", "ldapadd", "ldapdelete"), re.compile(r"(?<![A-Za-z0-9_-])(-w\s+)(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1[REDACTED_SECRET]"),
    (("htpasswd",), re.compile(r"(?<![A-Za-z0-9_-])(-[A-Za-z]*b[A-Za-z]*\s+\S+\s+\S+\s+)(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1[REDACTED_SECRET]"),
    (("openssl",), re.compile(r"(?i)(-(?:pass|passin|passout)\s+pass:)([^\s\"']+)"), r"\1[REDACTED_SECRET]"),
    (("gpg",), re.compile(r"(?i)(--passphrase(?:\s+|=))(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1[REDACTED_SECRET]"),
    (("snmpwalk", "snmpget", "snmpset", "snmpbulkwalk"), re.compile(r"(?<![A-Za-z0-9_-])(-[AXc]\s+)(?:\"[^\"]*\"|'[^']*'|[^\s\"']+)"), r"\1[REDACTED_SECRET]"),
)
# ANSI CSI (7-bit ESC[ and 8-bit C1 0x9b), OSC (7-bit ESC] and 8-bit 0x9d), and 2-byte charset ESC(B escapes
_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]")
_ANSI_ESC_RE = re.compile(r"\x1b[()*+\-./][0-9A-Za-z]")

# Standalone token formats (GitHub PATs/fine-grained, OpenAI/Stripe/Webhook, Slack, GitLab, PyPI, npm,
# Discord, Tailscale/Headscale, Vault, HuggingFace, Docker PAT, Google API/OAuth, SendGrid — Audit #12 S16)
_STANDALONE_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9_-]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}|glpat-[A-Za-z0-9_-]{16,}|pypi-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{20,}"
    r"|tskey-[A-Za-z0-9_-]{12,}|hskey-[A-Za-z0-9_-]{12,}"
    r"|hvs\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{16,}|dckr_pat_[A-Za-z0-9_-]{16,}"
    r"|AIza[A-Za-z0-9_-]{25,}|ya29\.[A-Za-z0-9._-]{16,}|SG\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}"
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
    """Linear-time O(n) PEM/PGP private key redactor (Audit #9 S10, #10 S12, #12 S16)."""
    if "PRIVATE KEY" not in text:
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


def _split_log_prefix(line: str) -> tuple[str, str] | None:
    """(prefix, last word) when the message part of a log line is one single word, else None. O(n)."""
    parts = line.rsplit(None, 1)
    if len(parts) == 1:
        return "", parts[0]
    if not parts:
        return None
    prefix = parts[0]
    # `Dec 23 10:00:00 nas1 app[812]: WORD`, `[x] WORD`, a bare container timestamp, or CRI's `... stdout F WORD`
    if prefix[-1] in ":]|>" or prefix.endswith((" F", " P")) or _TS_RE.fullmatch(prefix):
        return prefix + " ", parts[1]
    return None


_PEM_WORD_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}|=[A-Za-z0-9+/]{4}")


def _mask_pem_across_lines(lines: list[str]) -> tuple[list[str], int]:
    """Mask private key bodies whose BEGIN line, body and END line are separate log lines.

    Only single-word base64 lines after a BEGIN marker are masked, so lines other programs logged in between stay
    readable. Stops at END or after the same size cap the single-text redactor uses.
    """
    if not any("PRIVATE KEY" in ln or "[REDACTED_PEM_KEY]" in ln for ln in lines):
        return lines, 0
    out: list[str] = []
    count = 0
    budget = 0                                   # characters still looked at as a possible key body; 0 = not inside a key
    for line in lines:
        if "\n" in line:                         # one entry holding several lines
            parts = line.split("\n")
        else:
            parts = [line]
        done: list[str] = []
        for part in parts:
            text = _canonicalize(part)[0] if budget or "PRIVATE KEY" in part else part
            begins = [m.end() for m in _PEM_BEGIN_RE.finditer(text)]
            begins += [m.end() for m in re.finditer(r"\[REDACTED_PEM_KEY\]", text)]
            end = None
            for end in _PEM_END_RE.finditer(text):
                pass
            if begins:
                budget = 0 if end is not None and end.start() >= max(begins) else _PEM_MAX_BLOCK_LEN
            elif end is not None:
                if budget:
                    part = text[: end.start()] + "[REDACTED_PEM_KEY]" + text[end.end():]
                    count += 1
                budget = 0
            elif budget:
                budget = max(0, budget - len(text) - 1)
                split = _split_log_prefix(text)
                if split and _PEM_WORD_RE.fullmatch(split[1]) and (len(split[1]) >= 16 or len(split[1]) % 4 == 0 or split[1][0] == "="):
                    part = split[0] + "[REDACTED_PEM_KEY]"
                    count += 1
            done.append(part)
        out.append("\n".join(done))
    return out, count


def redact_log_lines(lines: list[str], config: RedactionConfig | None = None) -> list[tuple[str, int]]:
    """`redact_text` for consecutive log lines: a private key spread over several of them is removed as well."""
    cfg = config or RedactionConfig()
    if not cfg.enabled:
        return [(line, 0) for line in lines]
    masked, _ = _mask_pem_across_lines(lines)
    out = []
    for before, line in zip(lines, masked):
        text, n = redact_text(line, cfg)
        out.append((text, n + (1 if line != before else 0)))
    return out


def _url_userinfo_repl(match: re.Match[str]) -> str:
    scheme = match.group(1)
    user = match.group(2)
    if user is not None:
        return f"{scheme}{user}:[REDACTED_SECRET]@"
    return f"{scheme}[REDACTED_SECRET]@"


def _redact_cli_credentials(text: str) -> tuple[str, int]:
    """Linear-time per-line CLI credential redactor (Audit #12 S14)."""
    low_all = text.lower()
    active_rules = [
        (tools, rx, repl)
        for tools, rx, repl in _CLI_TOOL_RULES
        if any(tool in low_all for tool in tools)
    ]
    if not active_rules:
        return text, 0
    total = 0
    out_lines: list[str] = []
    for line in text.splitlines(keepends=True):
        low = line.lower()
        cur = line
        for tools, rx, repl in active_rules:
            if any(tool in low for tool in tools):
                cur, n = rx.subn(repl, cur)
                total += n
        out_lines.append(cur)
    return "".join(out_lines), total


# Every whitespace character except the ordinary space and newline
_WHITESPACE_RE = re.compile(r"[^\S \n]")


def _redact_cookie_headers(text: str) -> tuple[str, int]:
    """Redact all cookie values on Cookie: headers and the cookie value on Set-Cookie: headers (O(n))."""
    total = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal total
        prefix, body = match.group(1), match.group(2)
        if prefix.lower().startswith("set-cookie"):
            new_body, n = _COOKIE_PAIR_RE.subn(r"\1[REDACTED_SECRET]", body, count=1)
        else:
            new_body, n = _COOKIE_PAIR_RE.subn(r"\1[REDACTED_SECRET]", body)
        total += n
        return prefix + new_body

    return _COOKIE_HEADER_LINE_RE.sub(_repl, text), total


def _strip_invisible_and_escapes(text: str) -> tuple[str, int]:
    """Strip ANSI OSC/CSI/charset escapes and all invisible/zero-width/bidi/blank-filler characters.

    Characters that separate words (NBSP, U+3000, U+2028, \\r, \\v, ...) become an ordinary space instead: deleting
    them would glue `password<NBSP>value` together and hide it from every pattern below.
    """
    count = 0
    cleaned = _WHITESPACE_RE.sub(" ", text.replace("\r\n", "\n"))
    for _ in range(4):
        before = cleaned
        cleaned, n1 = _ANSI_OSC_RE.subn("", cleaned)
        cleaned, n2 = _ANSI_CSI_RE.subn("", cleaned)
        cleaned, n2b = _ANSI_ESC_RE.subn("", cleaned)
        cleaned, n3 = _ZERO_WIDTH_RE.subn("", cleaned)
        count += n1 + n2 + n2b + n3
        filtered = "".join(ch for ch in cleaned if not is_invisible(ch))
        if len(filtered) != len(cleaned):
            count += len(cleaned) - len(filtered)
            cleaned = filtered
        if cleaned == before:
            break
    return cleaned, count


def _canonicalize(text: str) -> tuple[str, int]:
    """Strip escapes and invisible characters, apply NFKC and fold Cyrillic lookalikes."""
    cleaned, count = _strip_invisible_and_escapes(text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    if _CYRILLIC_RE.search(cleaned):
        cleaned = cleaned.translate(_CYRILLIC_FOLD)
    return cleaned, count


# Words the patterns below recognise a secret by. Replacing one of them first would hide the secret next to it.
_ANCHOR_WORDS = (
    "authorization bearer basic digest cookie snmp-server community service tag asset serial number private key begin end "
    "pveapitoken pveauthcookie https http discord webhooks services slack ipmitool racadm sshpass mysqldump mariadb curl "
    "ldapsearch ldapmodify ldapadd ldapdelete htpasswd openssl passphrase snmpwalk snmpget snmpset snmpbulkwalk access preshared"
)
_SECRET_KEY_RE = re.compile(rf"(?i){_SECRET_KEY_ALT}")


def _redact_custom_literals(text: str, literals: list[str], *, first_pass: bool) -> tuple[str, int]:
    """Replace the operator's own must-hide strings, as written and in the canonical form of step 0, longest first."""
    forms = {f for lit in literals for f in (lit, _canonicalize(lit)[0]) if f.strip()}
    count = 0
    for form in sorted(forms, key=lambda f: (-len(f), f)):
        if form not in text:
            continue
        if not first_pass:
            count += text.count(form)
            text = text.replace(form, "[REDACTED_CUSTOM]")
        elif len(form) >= 6 and form.lower() not in _ANCHOR_WORDS and not _SECRET_KEY_RE.fullmatch(form):
            # Whole words only: a literal such as an address prefix must not cut a longer value in two
            text, n = re.subn(rf"(?<![A-Za-z0-9]){re.escape(form)}(?![A-Za-z0-9])", "[REDACTED_CUSTOM]", text)
            count += n
    return text, count


def redact_text(text: str, config: RedactionConfig | None = None) -> tuple[str, int]:
    """Redact private/tailnet/IPv6 IPs, MACs, Service Tags, tokens/secrets, and custom literals."""
    cfg = config or RedactionConfig()
    if not cfg.enabled:
        return text, 0

    count = 0
    cleaned = text

    # 0. Strip ANSI OSC/CSI terminal escape sequences & all invisible/format/blank-filler chars (Wave-2, #12 S17, Pass 9)
    cleaned, n = _canonicalize(cleaned)
    count += n

    # 0b. Custom literals while they are still whole: a pattern below may otherwise take a part and leave the rest
    cleaned, n = _redact_custom_literals(cleaned, cfg.custom_literals, first_pass=True)
    count += n

    # 1. PEM/PGP private keys (O(n)), webhooks, URL userinfo & query secrets, headers, XML, CLI, JWT/provider tokens
    cleaned, n = _redact_pem_private_keys(cleaned)
    count += n
    cleaned, n = _WEBHOOK_URL_RE.subn("[REDACTED_WEBHOOK_URL]", cleaned)
    count += n
    cleaned, n = _URL_USERINFO_RE.subn(_url_userinfo_repl, cleaned)
    count += n
    cleaned, n = _URL_QUERY_SECRET_RE.subn(r"\1[REDACTED_SECRET]", cleaned)
    count += n
    cleaned, n = _URL_ENCODED_SECRET_KV_RE.subn(r"\1[REDACTED_SECRET]", cleaned)
    count += n
    cleaned, n = _AUTH_HEADER_RE.subn(r"\1[REDACTED_SECRET]", cleaned)
    count += n
    cleaned, n = _AUTH_DIGEST_RE.subn(r"\1[REDACTED_SECRET]", cleaned)
    count += n
    cleaned, n = _AUTH_HEADER_BARE_RE.subn(r"\1\2[REDACTED_SECRET]", cleaned)
    count += n
    cleaned, n = _redact_cookie_headers(cleaned)
    count += n
    cleaned, n = _PVE_TOKEN_RE.subn(r"\1[REDACTED_SECRET]", cleaned)
    count += n
    cleaned, n = _SNMP_COMMUNITY_RE.subn(r"\1[REDACTED_SECRET]", cleaned)
    count += n
    cleaned, n = _JWT_RE.subn("[REDACTED_JWT]", cleaned)
    count += n
    cleaned, n = _AWS_KEY_RE.subn("[REDACTED_AWS_KEY]", cleaned)
    count += n
    cleaned, n = _STANDALONE_TOKEN_RE.subn("[REDACTED_TOKEN]", cleaned)
    count += n
    cleaned, n = _XML_SECRET_TAG_RE.subn(r"\1[REDACTED_SECRET]\3", cleaned)
    count += n
    cleaned, n = _ESCAPED_JSON_SECRET_KV_RE.subn(r"\1[REDACTED_SECRET]\3", cleaned)
    count += n
    cleaned, n = _redact_cli_credentials(cleaned)
    count += n
    cleaned, n = _QUOTED_SECRET_KV_DQ_RE.subn(r"\1[REDACTED_SECRET]\3", cleaned)
    count += n
    cleaned, n = _QUOTED_SECRET_KV_SQ_RE.subn(r"\1[REDACTED_SECRET]\3", cleaned)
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

    # 5. Custom literals again, now anywhere (short ones, parts of words, and any that are pattern words themselves)
    cleaned, n = _redact_custom_literals(cleaned, cfg.custom_literals, first_pass=False)
    return cleaned, count + n


def detect_prompt_injection(text: str) -> list[str]:
    """Return list of matched prompt-injection rule names found in untrusted log text (linear time)."""
    normalized, _ = _canonicalize(text)
    hits: list[str] = []
    for name, pattern in _SIMPLE_INJECTION_PATTERNS:
        if pattern.search(normalized):
            hits.append(name)

    # Linear-time two-part checks on each line (avoids quadratic backtracking and early-token masking)
    for segment in normalized.splitlines():
        if "pipe_to_shell" not in hits:
            m_exfil = _EXFIL_TOOL_RE.search(segment)
            if m_exfil and _PIPE_SHELL_RE.search(segment, m_exfil.end()):
                hits.append("pipe_to_shell")
        if "exfil_command" not in hits:
            m_exfil = _EXFIL_TOOL_RE.search(segment)
            if m_exfil and _SENSITIVE_TARGET_RE.search(segment, m_exfil.end()):
                hits.append("exfil_command")
        if "secret_read_command" not in hits:
            m_read = _SECRET_READ_TOOL_RE.search(segment)
            if m_read and _SENSITIVE_TARGET_RE.search(segment, m_read.end()):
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

    for line, (redacted, rcount) in zip(non_empty, redact_log_lines(non_empty, cfg)):
        inj_flags = detect_prompt_injection(line)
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

    # The model reads these lines one after the other, so an instruction split over two of them must be found as well.
    all_injection_reasons.update(detect_prompt_injection("\n".join(item.text for item in ordered_lines)))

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
