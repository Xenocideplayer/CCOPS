"""Fail if tracked files contain real-looking LAN IPs, MACs, Service Tags or tokens.

  python tests/privacy_scan.py            # scan git-tracked files
  python tests/privacy_scan.py FILE...    # scan given files

Add a deliberate exception on the same line with:  privacy-ok
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATTERNS = {
    "private IPv4": re.compile(
        r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![\d.])"
    ),
    "tailnet IPv4": re.compile(r"(?<![\d.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?![\d./])"),
    "MAC address": re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
    "Service Tag": re.compile(r"service[ _-]?tag\W{0,4}[A-Z0-9]{7}\b", re.I),
    "token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|[MNO][A-Za-z\d_-]{23,25}\.[\w-]{6}\.[\w-]{27,})\b"),
}
SKIP_SUFFIX = {".png", ".jpg", ".gif", ".zip", ".db"}


def scan_file(path: Path) -> list[str]:
    hits = []
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return hits
    for n, line in enumerate(text.splitlines(), 1):
        if "privacy-ok" in line:
            continue
        for name, rx in PATTERNS.items():
            if rx.search(line):
                hits.append(f"{path}:{n}: {name}")
    return hits


def main(argv: list[str]) -> int:
    if argv:
        files = [Path(a) for a in argv]
    else:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        files = [ROOT / f for f in out.splitlines()]
    hits = [h for f in files if f.suffix.lower() not in SKIP_SUFFIX for h in scan_file(f)]
    print("\n".join(hits) if hits else "privacy scan: clean")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
