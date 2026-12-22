"""SHA-256 tamper lock for audit repro tests.

  python tests/audit_lock.py lock tests/audit1_repro.py   # record hash after confirming RED
  python tests/audit_lock.py check                        # verify all locked files (CI gate)
  python tests/audit_lock.py check --base origin/main     # also: nothing locked on the base may be dropped or re-locked
                                                          # without docs/AUDIT_LOG.md changing in the same change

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
import subprocess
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


# Files that change how pytest finds or judges tests. One of these outside tests/ (a root conftest.py that rewrites failures
# into passes, a pytest.toml that outranks pytest.ini) can turn the whole suite green, so none may exist.
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", ".mypy_cache", ".ruff_cache"}
FORBIDDEN_ROOT_FILES = ("pytest.toml", ".pytest.toml", ".pytest.ini", "tox.ini", "setup.cfg", "conftest.py")


def _walk(base: Path):
    for p in sorted(base.iterdir()):
        if p.is_dir():
            if p.name not in SKIP_DIRS:
                yield from _walk(p)
        else:
            yield p


def test_config_problems() -> list[str]:
    out = []
    for p in _walk(ROOT):
        rel = p.relative_to(ROOT).as_posix()
        top = rel.split("/", 1)[0]
        if p.name == "conftest.py" and top != "tests":
            out.append(f"STRAY CONFTEST: {rel} (conftest.py may live only under tests/)")
        elif "/" not in rel and rel in FORBIDDEN_ROOT_FILES:
            out.append(f"TEST CONFIG THAT OUTRANKS pytest.ini: {rel}")
    return out


def _git_show(ref: str, rel: str) -> str | None:
    try:
        return subprocess.run(["git", "show", f"{ref}:{rel}"], cwd=ROOT, capture_output=True, check=True).stdout.decode("utf-8")
    except (OSError, subprocess.CalledProcessError):
        return None


def base_problems(base: str, locked: dict) -> list[str]:
    """Compared with the base branch: a locked entry that is gone, or re-locked to a new hash, needs a note in AUDIT_LOG.md."""
    text = _git_show(base, "tests/audit_hashes.json")
    if text is None:
        return [f"cannot read tests/audit_hashes.json from {base} (fetch the full history)"]
    try:
        before = json.loads(text)
    except ValueError:
        return [f"tests/audit_hashes.json on {base} is not valid JSON"]
    try:
        changed = subprocess.run(["git", "diff", "--name-only", f"{base}...HEAD"], cwd=ROOT, capture_output=True,
                                 check=True).stdout.decode("utf-8", "replace").split()
    except (OSError, subprocess.CalledProcessError):
        return [f"cannot compare with {base} (fetch the full history)"]
    noted = "docs/AUDIT_LOG.md" in changed
    out = []
    for rel, want in before.items():
        if rel not in locked:
            out.append(f"LOCKED ENTRY REMOVED: {rel}")
        elif locked[rel] != want and not noted:
            out.append(f"LOCKED ENTRY RE-LOCKED without a note in docs/AUDIT_LOG.md: {rel}")
    return out


def check(base: str | None = None) -> int:
    bad = 0
    locked = load()
    if not locked:
        print("NO LOCKED FILES: tests/audit_hashes.json is empty or missing")
        bad += 1
    # Every audit reproduction must be locked: a new, unlisted one would be editable without anyone noticing.
    # Any folder under tests/ counts, because pytest collects audit*_repro.py from all of them.
    for p in sorted((ROOT / "tests").rglob("audit*_repro.py")):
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
    for line in test_config_problems() + (base_problems(base, locked) if base else []):
        print(line)
        bad += 1
    print("audit lock: OK" if not bad else f"audit lock: {bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "lock":
        sys.exit(lock(sys.argv[2:]))
    if len(sys.argv) == 2 and sys.argv[1] == "check":
        sys.exit(check())
    if len(sys.argv) == 4 and sys.argv[1] == "check" and sys.argv[2] == "--base":
        sys.exit(check(sys.argv[3]))
    print(__doc__)
    sys.exit(2)
