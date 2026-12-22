"""Fail if tracked files contain real-looking LAN IPs, MACs, Service Tags or tokens.

  python tests/privacy_scan.py            # scan git-tracked files
  python tests/privacy_scan.py FILE...    # scan given files

Add a deliberate exception on the same line with:  privacy-ok

A file that cannot be read, or a database that is tracked at all, is reported as a hit: silence is never "clean".
"""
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
    "tailnet IPv4": re.compile(r"(?<![\d.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?!\d|\.\d|/)"),
    "private IPv6": re.compile(r"(?<![0-9A-Fa-f:])(?:fe80|f[cd][0-9a-f]{2})(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:])", re.I),
    "MAC address": re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
    "MAC address (dotted)": re.compile(r"\b[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\b"),
    "Service Tag": re.compile(r"service[ _-]?tag\W{0,4}[A-Z0-9]{7}\b", re.I),
    "token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|[MNO][A-Za-z\d_-]{23,25}\.[\w-]{6}\.[\w-]{27,})\b"),
    "token (other formats)": re.compile(
        r"\b(?:github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{25,}"
        r"|xox[abprs]-[A-Za-z0-9-]{10,}|tskey-[A-Za-z0-9-]{10,})\b"
    ),
    "private key": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "Proxmox API token": re.compile(r"PVEAPIToken=[^\s=]+![^\s=]+=[0-9a-fA-F-]{20,}"),
    "Discord webhook": re.compile(r"discord(?:app)?\.com/api/webhooks/\d+/[\w-]{20,}"),
}
# The locked audit reproductions contain synthetic attack fixtures (fake keys, fake tokens, IPv6 samples) and cannot be edited
# to carry a marker, so for them only the original rules apply.
LEGACY_RULES = {"private IPv4", "tailnet IPv4", "MAC address", "Service Tag", "token"}
SKIP_SUFFIX = {".png", ".jpg", ".gif", ".zip"}
DATABASE_SUFFIX = {".db", ".sqlite", ".sqlite3"}


def _decode(raw: bytes) -> str:
    """Text of a file in whatever encoding it was saved in. Bytes that are not text are still scanned, never skipped."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    if b"\x00" in raw[:4096]:                       # UTF-16 without a byte-order mark
        for enc in ("utf-16-le", "utf-16-be"):
            text = raw.decode(enc, errors="replace")
            if sum(c.isprintable() or c in "\r\n\t" for c in text) > 0.9 * max(len(text), 1):
                return text
    return raw.decode("utf-8", errors="replace")


def scan_file(path: Path) -> list[str]:
    hits = []
    if path.suffix.lower() in DATABASE_SUFFIX:
        return [f"{path}:1: database file (never commit a state store)"]
    try:
        text = _decode(path.read_bytes())
    except OSError:
        return [f"{path}:1: unreadable file (could not be scanned)"]
    locked = path.name.startswith("audit") and path.name.endswith("_repro.py")
    for n, line in enumerate(text.splitlines(), 1):
        if "privacy-ok" in line:
            continue
        for name, rx in PATTERNS.items():
            if locked and name not in LEGACY_RULES:
                continue
            if rx.search(line):
                hits.append(f"{path}:{n}: {name}")
    return hits


def main(argv: list[str]) -> int:
    if argv:
        files = [Path(a) for a in argv]
    else:
        # -z: names come back raw, so a file with a non-ASCII name is not quoted into something that cannot be opened.
        out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
        files = [ROOT / f.decode("utf-8", errors="surrogateescape") for f in out.split(b"\0") if f]
    hits = [h for f in files if f.suffix.lower() not in SKIP_SUFFIX for h in scan_file(f)]
    print("\n".join(hits) if hits else "privacy scan: clean")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
