"""Fail if tracked files contain real-looking LAN IPs, MACs, Service Tags or tokens.

  python tests/privacy_scan.py            # scan git-tracked files
  python tests/privacy_scan.py FILE...    # scan given files
  python tests/privacy_scan.py --history BASE   # also scan every file version and every commit message in BASE..HEAD

Add a deliberate exception on the same line with:  privacy-ok

A file that cannot be read, or a database that is tracked at all, is reported as a hit: silence is never "clean".
"""
import sys

if __name__ == "__main__":
    # Run as a script, Python puts this folder first on the import path, so a file added here named like a standard module
    # (json.py, re.py) would be imported instead and could make the scan pass. Take the folder off before importing anything.
    _os = sys.modules["os"]                       # loaded at start-up; importing it again could pick up a planted file
    _here = _os.path.dirname(_os.path.abspath(__file__))
    sys.path[:] = [p for p in sys.path if p and _os.path.abspath(p) != _here]

import bz2
import hashlib
import io
import json
import lzma
import re
import subprocess
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# An address that ends a sentence ("...at <address>.") still counts: only a following digit, or a dot and a digit, extends it.
_END = r"(?!\d|\.\d)"
PATTERNS = {
    "private IPv4": re.compile(
        r"(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}" + _END
    ),
    "tailnet IPv4": re.compile(r"(?<![\d.])(?!100\.64\.0\.0/10(?!\d))100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?!\d|\.\d)"),
    # Any other address that is routable: a VPS, an ISP-assigned address. Documentation (192.0.2/24, 198.51.100/24, 203.0.113/24),
    # loopback, link-local, "this network" and the broadcast ranges are fine. Version numbers have no leading zeros and rarely four parts.
    "public IPv4": re.compile(
        r"(?<![\w.])(?<!(?i:version ))(?<!(?i:ver\. ))(?!(?:8\.8\.8\.[08]|8\.8\.4\.4|1\.1\.1\.1|9\.9\.9\.9)(?!\w))(?!(?:0|127|169\.254|192\.0\.2|198\.1[89]|198\.51\.100|203\.0\.113|2(?:2[4-9]|[345]\d)|10|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.)"
        r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\w]|\.\w)"
    ),
    "public IPv6": re.compile(r"(?<![0-9A-Fa-f:.])(?!(?:fe80|f[cd][0-9a-f]{2}|2001:0?db8|::1)\b)[23][0-9a-f]{3}(?::[0-9a-f]{1,4}){4,7}(?![0-9A-Fa-f:])", re.I),
    "private IPv6": re.compile(r"(?<![0-9A-Fa-f:])(?:fe80|f[cd][0-9a-f]{2})(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:])", re.I),
    "MAC address": re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
    "MAC address (no separator)": re.compile(r"(?i:\b(?:mac|hwaddr|hw[ _-]?address|ether)\w{0,8}\W{1,4})[0-9a-f]{12}\b", re.I),
    "MAC address (dotted)": re.compile(r"\b[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\b"),
    "Service Tag": re.compile(r"(?:service[ _-]?tag|svc[ _-]?tag)(?:\W|is|number|no)*[A-Z0-9]{7}\b", re.I),
    "serial number": re.compile(r"(?i:serial(?:[ _-]?(?:number|no))?|sn)\W{1,6}(?=[A-Z0-9-]*\d)(?=[A-Z0-9-]*[A-Z])[A-Z0-9][A-Z0-9-]{6,}\b"),
    "token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|[MNO][A-Za-z\d_-]{23,25}\.[\w-]{6}\.[\w-]{27,})\b"),
    "token (other formats)": re.compile(
        r"\b(?:github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{25,}"
        r"|xox[abprs]-[A-Za-z0-9-]{10,}|tskey-[A-Za-z0-9-]{10,})\b"
    ),
    "token (provider formats)": re.compile(
        r"\b(?:nvapi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{30,}|hskey-[A-Za-z0-9_-]{10,}"
        r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|(?:sk|rk|pk)_live_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_-]{30,})"
    ),
    "bearer token": re.compile(r"\bBearer\s+(?![<{$%*]|(?i:token|xxx|your|example|secret|test|abc|placeholder|redacted))[A-Za-z0-9._~+/=-]{20,}"),
    "credential assignment": re.compile(
        # name = value, "name": "value", NAME_PASS: value ... in any case, where the value is a real-looking secret and not a
        # variable name, a type, a function call or a placeholder
        r"(?i:\b(?:[a-z][a-z0-9_.-]*)?(?:token(?!iz)|secret|pass|passwd|password|api_?key|apikey|key)[a-z0-9_.-]*)['\"]?\s*[=:]\s*['\"]?"
        r"(?![A-Z0-9_]+\b)(?![$<{%\[(*@])(?![A-Za-z0-9_.]*\()(?!(?i:[^\s'\"]*(?:replace|example|changeme|placeholder|wrong|your|dummy|fake|sample|xxx|redact|secret_value|password_here|none|null|true|false|str\b|env\b)))"
        r"(?=[^\s'\",;)\]}]{0,60}[0-9])(?=[^\s'\",;)\]}]{0,60}[A-Za-z])[^\s'\",;)\]}]{7,}"
    ),
    "credential assignment (long word)": re.compile(
        r"(?i:\b(?:[a-z][a-z0-9_.-]*)?(?:token(?!iz)|secret|passwd|password|api_?key|apikey)[a-z0-9_.-]*)['\"]?\s*[=:]\s*['\"]?"
        r"(?![$<{%\[(*@])(?!(?i:[A-Za-z0-9+/=-]*(?:replace|example|changeme|placeholder|wrong|your|dummy|fake|sample|xxx|redact|env)))[A-Za-z0-9+/=-]{16,}(?![\w.(])"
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


# These audit reproductions exist already and contain synthetic attack fixtures (fake keys, tokens, IPv6 samples) that cannot be
# edited to carry a marker, so for them only the original rules apply. The relaxation is tied to the CONTENT (SHA-256 of the
# file with LF line endings), never to a path: a secret put into one of these files and removed again, or the same bytes in
# another file, get no relaxation unless they are exactly one of these 14 known files.
RELAXED_SHA256 = frozenset({
    "c31c280a936773d4004b09f51eb89ce74f78588d7d9ab491fbbf5821859975b4",
    "52ccc3fcc574e524edd749c3e57243f0be2a237a66e85e526a596ecaaa344916",
    "5da86ff637533b4b8d579802f308d37267bc0349fea1d99719b2f002c2777e2c",
    "984183e225509b37b4df6aa8567d58ca9a397d5794f9a91e4b920dce52cda88a",
    "944a7d1dfe0a3dcb0b2ca0553c0a40f5e414186c2883fa223c23529df03ce5f1",
    "03556c238744c8f243cad5b49d48984d8d8b76ffacc1a9da18b2da70afc4d8ef",
    "1180a60f1cdc310cea69c068f9d84e71b688aa6c456579e8ba48f9a605c61ebb",
    "d0f003a66713b67f6d3c39f0f690bed42514f779a27b754eb1ad256f66a385d2",
    "66387ea260d2e68c8a23cf2a6b4ba1e7fdd95d48b02ee6ca468676e18c13dfb6",
    "f70b3774719f36c591cd0fdcefe55d203f320335b7a7bd28921f51517d697e4e",
    "25cdb96af3a9a4aacc77b06fe32a566e5abd0f6881557e289273f26e740a018f",
    "2f237a311532114b5fd4359252a4792594f94c5f113f54b37a09c0ebef07c593",
    "543066633bae01f1d641e6038e9138e7df436945cde9dfea341621c522669b2e",
    "0830820fe7a04d5be3c825a505a59a5acc060142b0d90da11066ca66538880e0",
})
MAX_ENTRIES = 2000
MAX_DEPTH = 4


def _layers(raw: bytes, problems: list[str], depth: int = 0) -> list[bytes]:
    """The bytes of a file and of everything packed inside it (gzip, bzip2, xz, zip and so on, nested), bounded. A layer that
    cannot be opened, or that grows past the limit, is a problem: it is reported, never skipped."""
    out = [raw]
    if depth >= MAX_DEPTH:
        if raw[:2] in (b"\x1f\x8b", b"BZ", b"PK") or raw[:6] == b"\xfd7zXZ\x00":
            problems.append("packed too deeply to scan")
        return out
    inner: list[bytes] = []
    try:
        if raw[:2] == b"\x1f\x8b":
            data, rest = b"", raw
            while rest[:2] == b"\x1f\x8b" and len(data) <= MAX_UNPACKED:      # one member after another, padding between
                d = zlib.decompressobj(31)
                data += d.decompress(rest, MAX_UNPACKED + 1 - len(data))
                rest = d.unused_data.lstrip(b"\0") if d.eof else b""
            if len(data) > MAX_UNPACKED:
                problems.append("compressed data grows past the scan limit")
            else:
                inner.append(data)
        elif raw[:3] == b"BZh":
            data, rest = b"", raw
            while rest[:3] == b"BZh" and len(data) <= MAX_UNPACKED:
                d = bz2.BZ2Decompressor()
                data += d.decompress(rest, MAX_UNPACKED + 1 - len(data))
                rest = d.unused_data.lstrip(b"\0") if d.eof else b""
            (problems.append("compressed data grows past the scan limit") if len(data) > MAX_UNPACKED else inner.append(data))
        elif raw[:6] == b"\xfd7zXZ\x00":
            data, rest = b"", raw
            while rest[:6] == b"\xfd7zXZ\x00" and len(data) <= MAX_UNPACKED:
                d = lzma.LZMADecompressor()
                data += d.decompress(rest, MAX_UNPACKED + 1 - len(data))
                rest = d.unused_data.lstrip(b"\0") if d.eof else b""
            (problems.append("compressed data grows past the scan limit") if len(data) > MAX_UNPACKED else inner.append(data))
        elif raw[:1] == b"\x5d" and raw[1:3] == b"\x00\x00" and len(raw) > 13:          # legacy .lzma; plain text can start with "]"
            try:
                data = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(raw, MAX_UNPACKED + 1)
                (problems.append("compressed data grows past the scan limit") if len(data) > MAX_UNPACKED else inner.append(data))
            except lzma.LZMAError:
                pass
        elif raw[:4] == b"%PDF":
            for m in re.finditer(rb"stream\r?\n", raw):
                try:
                    inner.append(zlib.decompressobj().decompress(raw[m.end():m.end() + MAX_UNPACKED], MAX_UNPACKED))
                except zlib.error:
                    continue
        if b"PK\x05\x06" in raw[-70000:] or raw[:4] == b"PK\x03\x04":            # also a zip with a prefix (self-extracting)
            try:
                z = zipfile.ZipFile(io.BytesIO(raw))
            except zipfile.BadZipFile:
                if raw[:4] == b"PK\x03\x04":
                    raise
                z = None
            if z is not None:
                with z:
                    infos = z.infolist()
                    if len(infos) > MAX_ENTRIES:
                        problems.append("archive holds too many files to scan")
                    budget = MAX_UNPACKED
                    for info in infos[:MAX_ENTRIES]:
                        inner.append(info.filename.encode("utf-8", "replace"))
                        if info.is_dir():
                            continue
                        if info.file_size > budget:
                            problems.append("archive member grows past the scan limit")
                            break
                        budget -= info.file_size
                        inner.append(z.read(info))
    except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError, zipfile.BadZipFile, NotImplementedError, RuntimeError):
        problems.append("compressed data is damaged or cannot be opened")
    for blob in inner:
        out += _layers(blob, problems, depth + 1)
    return out


def _texts(raw: bytes) -> list[str]:
    """Every reading of some bytes that could hide a secret: plain text, and (when there are NUL bytes) UTF-16 and UTF-32 either
    way round, with or without a byte-order mark."""
    out = [raw.decode("utf-8", errors="replace")]
    if b"\x00" in raw:
        for enc in ("utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"):
            out.append(raw.decode(enc, errors="replace"))
    return out


def scan_text(label: str, text: str, *, locked: bool = False, first_line: int = 1, marker: bool = True) -> list[str]:
    hits = []
    for n, line in enumerate(text.splitlines(), first_line):
        if marker and "privacy-ok" in line:
            continue
        for name, rx in PATTERNS.items():
            if locked and name not in LEGACY_RULES:
                continue
            if rx.search(line):
                hits.append(f"{label}:{n}: {name}")
    return hits


def scan_bytes(label: str, name: str, raw: bytes) -> list[str]:
    """Scan one file version. `label` is how it is reported, `name` its path in the repository (every folder name is scanned too)."""
    if DATABASE_NAME.search(name.rsplit("/", 1)[-1]) or raw.startswith(b"SQLite format 3\x00"):
        return [f"{label}:1: database file (never commit a state store)"]
    locked = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest() in RELAXED_SHA256
    hits = scan_text(label, name, locked=False)                 # a name can carry an address too
    problems: list[str] = []
    seen: set[str] = set()
    # Every file is read as text, whatever its name or first bytes say: an image header followed by text is still text.
    for blob in _layers(raw, problems):
        for text in _texts(blob):
            for h in scan_text(label, text, locked=locked):
                if h not in seen:
                    seen.add(h)
                    hits.append(h)
    hits += [f"{label}:1: {p} (could not be scanned)" for p in dict.fromkeys(problems)]
    return hits


def scan_file(path: Path) -> list[str]:
    try:
        raw = path.read_bytes()
    except OSError:
        return [f"{path}:1: unreadable file (could not be scanned)"]
    try:
        rel = path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        rel = path.name
    return scan_bytes(str(path), rel, raw)


def _git(*args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, check=True).stdout


def scan_history(base: str) -> list[str]:
    """Everything BASE..HEAD adds, so a secret added and removed again in one change is still found: every commit message and
    author line (no line is skipped), and every version of every file the commits introduced (merges, binary and UTF-16 files
    included). A shallow clone cannot do this, and that is reported rather than passed over."""
    hits: list[str] = []
    try:
        log = _git("log", "--format=%x00%h%n%an <%ae>%n%cn <%ce>%n%B", f"{base}..HEAD").decode("utf-8", errors="replace")
        for chunk in log.split("\x00")[1:]:
            head, _, body = chunk.partition("\n")
            hits += scan_text(f"commit {head}", body, marker=False)         # the marker never hides commit text
        # Every path any commit touched, whether or not its content is new (a rename there and back leaves no new blob).
        names = _git("log", "-m", "--name-only", "--format=", "-z", f"{base}..HEAD").split(b"\0")
        for raw_name in dict.fromkeys(n for n in names if n.strip()):
            hits += scan_text("path", raw_name.decode("utf-8", errors="replace"), marker=False)
        listing = _git("rev-list", "--objects", f"{base}..HEAD").splitlines()
        wanted = [ln.split(b" ", 1) for ln in listing if b" " in ln]               # tree and blob lines carry a path
        if len(wanted) > 20000:
            return hits + ["history:1: too many changed files to scan"]
        proc = subprocess.Popen(["git", "cat-file", "--batch"], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert proc.stdin is not None and proc.stdout is not None
        for sha, path in wanted:
            proc.stdin.write(sha + b"\n")
            proc.stdin.flush()
            header = proc.stdout.readline().split()
            if len(header) != 3:
                continue
            raw = proc.stdout.read(int(header[2]))
            proc.stdout.read(1)
            if header[1] != b"blob":
                continue
            name = path.decode("utf-8", errors="replace")
            hits += scan_bytes(f"{name} (history {sha[:8].decode()})", name, raw)
        proc.stdin.close()
        proc.wait()
    except (OSError, subprocess.CalledProcessError):
        return hits + [f"history:1: could not read {base}..HEAD (fetch the full history)"]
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
