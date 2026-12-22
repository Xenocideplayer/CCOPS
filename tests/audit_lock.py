"""SHA-256 tamper lock for audit repro tests.

  python tests/audit_lock.py lock tests/audit1_repro.py   # record hash after confirming RED
  python tests/audit_lock.py check                        # verify all locked files (CI gate)

A locked file that changes or disappears fails the check. To legitimately
change one, the audit owner re-locks it and says why in docs/AUDIT_LOG.md.
"""
import sys

if __name__ == "__main__":
    # Run as a script, Python puts this folder first on the import path: a file added here named like a standard module
    # (json.py, hashlib.py) would be imported instead and could make the check pass. Take the folder off first.
    _os = sys.modules["os"]
    _here = _os.path.dirname(_os.path.abspath(__file__))
    sys.path[:] = [p for p in sys.path if p and _os.path.abspath(p) != _here]

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HASHES = ROOT / "tests" / "audit_hashes.json"


def sha256(path: Path) -> str:
    # Normalise line endings so Windows/Linux checkouts agree.
    data = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def load() -> dict:
    return json.loads(HASHES.read_text()) if HASHES.exists() else {}


def lock(files: list[str]) -> int:
    hashes = load()
    for f in files:
        p = (ROOT / f).resolve()
        if not p.is_file():
            print(f"missing: {f}")
            return 1
        hashes[p.relative_to(ROOT).as_posix()] = sha256(p)
    HASHES.write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n")
    return 0


def check() -> int:
    bad = 0
    locked = load()
    if not locked:
        print("NO LOCKED FILES: tests/audit_hashes.json is empty or missing")
        bad += 1
    # Every audit reproduction must be locked: a new, unlisted one would be editable without anyone noticing.
    for p in sorted((ROOT / "tests").glob("audit*_repro.py")):
        if p.relative_to(ROOT).as_posix() not in locked:
            print(f"UNLOCKED AUDIT FILE: {p.relative_to(ROOT).as_posix()}")
            bad += 1
    for rel, want in locked.items():
        p = ROOT / rel
        if not p.is_file():
            print(f"LOCKED FILE MISSING: {rel}")
            bad += 1
        elif sha256(p) != want:
            print(f"LOCKED FILE MODIFIED: {rel}")
            bad += 1
    print("audit lock: OK" if not bad else f"audit lock: {bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "lock":
        sys.exit(lock(sys.argv[2:]))
    if len(sys.argv) == 2 and sys.argv[1] == "check":
        sys.exit(check())
    print(__doc__)
    sys.exit(2)
