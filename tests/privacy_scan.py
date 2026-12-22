"""Fail if tracked files contain real-looking LAN IPs, MACs, Service Tags or tokens.

  python tests/privacy_scan.py            # scan git-tracked files
  python tests/privacy_scan.py FILE...    # scan given files
  python tests/privacy_scan.py --history BASE   # also scan every line added, and every commit message, in BASE..HEAD

Add a deliberate exception on the same line with:  privacy-ok

A file that cannot be read, or a database that is tracked at all, is reported as a hit: silence is never "clean".
"""
import gzip
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# An address that ends a sentence ("...at <address>.") still counts: only a following digit, or a dot and a digit, extends it.
_END = r"(?!\d|\.\d)"
PATTERNS = {
    "private IPv4": re.compile(
        r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}" + _END
    ),
    "tailnet IPv4": re.compile(r"(?<![\d.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?!\d|\.\d|/10(?!\d))"),
    "private IPv6": re.compile(r"(?<![0-9A-Fa-f:])(?:fe80|f[cd][0-9a-f]{2})(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:])", re.I),
    "MAC address": re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
    "MAC address (dotted)": re.compile(r"\b[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\b"),
    "Service Tag": re.compile(r"service[ _-]?tag\W{0,4}[A-Z0-9]{7}\b", re.I),
    "token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|[MNO][A-Za-z\d_-]{23,25}\.[\w-]{6}\.[\w-]{27,})\b"),
    "token (other formats)": re.compile(
        r"\b(?:github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{25,}"
        r"|xox[abprs]-[A-Za-z0-9-]{10,}|tskey-[A-Za-z0-9-]{10,})\b"
    ),
    "token (provider formats)": re.compile(
        r"\b(?:nvapi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{30,}|hskey-[A-Za-z0-9_-]{10,}"
        r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
    ),
    "credential assignment": re.compile(
        # NAME_TOKEN=value, NAME_PASS: value ... where the value is a real-looking secret, not a variable name or a placeholder
        r"\b[A-Z][A-Z0-9_]*(?:TOKEN|SECRET|PASS|PASSWORD|API_KEY|APIKEY|KEY)[A-Z0-9_]*\s*[=:]\s*['\"]?"
        r"(?![A-Z0-9_]+\b)(?!(?i:[^\s'\"]*(?:replace|example|changeme|placeholder|wrong|your|dummy|fake|sample|xxx)))(?=[A-Za-z0-9+/_.=-]*\d)(?=[A-Za-z0-9+/_.=-]*[A-Za-z])[A-Za-z0-9+/_.=-]{12,}"
    ),
    "Proxmox token id": re.compile(r"@[a-z]+![A-Za-z0-9_-]+=[0-9a-fA-F-]{20,}"),
    "WireGuard private key": re.compile(r"PrivateKey\s*=\s*[A-Za-z0-9+/]{42}[A-Za-z0-9+/=]"),
    "password in address": re.compile(
        r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:(?!(?i:pass|password|token|secret|pw|xxx+|\*+)@)(?=[^/\s@{$<]*\d)[^/\s@{$<]{6,}@"
    ),
    "webhook": re.compile(r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/\w{20,}|discord(?:app)?\.com/api/v\d+/webhooks/\d+/[\w-]{20,}"),
    "private key": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----"),
    "Proxmox API token": re.compile(r"PVEAPIToken=[^\s=]+![^\s=]+=[0-9a-fA-F-]{20,}"),
    "Discord webhook": re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}"),
}
# The locked audit reproductions contain synthetic attack fixtures (fake keys, fake tokens, IPv6 samples) and cannot be edited
# to carry a marker, so for them only the original rules apply.
LEGACY_RULES = {"private IPv4", "tailnet IPv4", "MAC address", "Service Tag", "token"}
# Only a file that really is an image or archive is skipped: the first bytes decide, never the name.
BINARY_MAGIC = {".png": b"\x89PNG", ".jpg": b"\xff\xd8\xff", ".gif": b"GIF8", ".zip": b"PK\x03\x04"}
DATABASE_NAME = re.compile(r"\.(?:db|sqlite3?)(?:[-.]|$)", re.I)       # also .db-wal, .sqlite.bak
MAX_UNPACKED = 8 * 1024 * 1024


def _locked_files() -> set[str]:
    """Files whose hash is recorded in tests/audit_hashes.json: only these may use the relaxed rules."""
    try:
        return set(json.loads((ROOT / "tests" / "audit_hashes.json").read_text()))
    except (OSError, ValueError):
        return set()


def _texts(raw: bytes) -> list[str]:
    """Every reading of a file's bytes that could hide a secret: plain text, and (when it has NUL bytes) UTF-16 and UTF-32 either
    way round, with or without a byte-order mark. A compressed file is unpacked (bounded) and read too."""
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.GzipFile(fileobj=__import__("io").BytesIO(raw)).read(MAX_UNPACKED)
        except (OSError, EOFError):
            pass
    out = [raw.decode("utf-8", errors="replace")]
    if b"\x00" in raw:
        for enc in ("utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"):
            out.append(raw.decode(enc, errors="replace"))
    return out


def scan_text(label: str, text: str, *, locked: bool = False, first_line: int = 1) -> list[str]:
    hits = []
    for n, line in enumerate(text.splitlines(), first_line):
        if "privacy-ok" in line:
            continue
        for name, rx in PATTERNS.items():
            if locked and name not in LEGACY_RULES:
                continue
            if rx.search(line):
                hits.append(f"{label}:{n}: {name}")
    return hits


def scan_file(path: Path) -> list[str]:
    if DATABASE_NAME.search(path.name):
        return [f"{path}:1: database file (never commit a state store)"]
    try:
        raw = path.read_bytes()
    except OSError:
        return [f"{path}:1: unreadable file (could not be scanned)"]
    if raw.startswith(b"SQLite format 3\x00"):
        return [f"{path}:1: database file (never commit a state store)"]
    magic = BINARY_MAGIC.get(path.suffix.lower())
    if magic is not None and raw.startswith(magic):
        return []
    try:
        rel = path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        rel = ""
    locked = path.name.startswith("audit") and path.name.endswith("_repro.py") and rel in _locked_files()
    hits = scan_text(str(path), str(path.name), locked=False)            # a name can carry an address too
    seen = set()
    for text in _texts(raw):
        for h in scan_text(str(path), text, locked=locked):
            if h not in seen:
                seen.add(h)
                hits.append(h)
    return hits


def scan_history(base: str) -> list[str]:
    """Lines added anywhere in BASE..HEAD (so a secret added and removed again in one change is still found) and the commit
    messages. A shallow clone cannot do this, and that is reported rather than passed over."""
    try:
        out = subprocess.run(["git", "log", "-p", "--no-color", "--format=%x00commit %h%n%B", f"{base}..HEAD"],
                             cwd=ROOT, capture_output=True, check=True).stdout.decode("utf-8", errors="replace")
    except (OSError, subprocess.CalledProcessError):
        return [f"history:1: could not read {base}..HEAD (fetch the full history)"]
    hits, current = [], "?"
    for line in out.splitlines():
        if line.startswith("\x00commit "):
            current = line[len("\x00commit "):]
        elif line.startswith("+++ ") or line.startswith("--- "):
            continue
        else:
            text = line[1:] if line.startswith("+") else line if not line.startswith(("-", " ")) else ""
            hits += scan_text(f"commit {current}", text)
    return hits


def main(argv: list[str]) -> int:
    history: list[str] = []
    if argv[:1] == ["--history"] and len(argv) == 2:
        history, argv = scan_history(argv[1]), []
    if argv:
        files = [Path(a) for a in argv]
    else:
        # -z: names come back raw, so a file with a non-ASCII name is not quoted into something that cannot be opened.
        out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
        files = [ROOT / f.decode("utf-8", errors="surrogateescape") for f in out.split(b"\0") if f]
    hits = history + [h for f in files for h in scan_file(f)]
    print("\n".join(hits) if hits else "privacy scan: clean")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
