"""Unified CCOPS / ClawOps CI & Pre-Push Verification Gate (NuMos-style).

Runs:
  1. tests/audit_lock.py check            (SHA-256 tamper lock on locked audit repro tests)
  2. tests/privacy_scan.py                (zero real LAN/tailnet IPs, MACs, Service Tags, tokens)
  3. openshell policy lint openshell/*.yaml
  4. pytest -v                            (unit + audit repro + audit_tools suites)
  5. tests/dogfood_fuzz.py --iters 500    (when --fuzz is passed)
  6. Optional --live-openshell            (scripts/test-openshell-security.sh)
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(label: str, cmd: list[str]) -> bool:
    print(f"\n=== [CI GATE] {label} ===")
    proc = subprocess.run(cmd, cwd=ROOT, check=False)
    if proc.returncode != 0:
        print(f"[FAIL] {label} (exit {proc.returncode})")
        return False
    print(f"[PASS] {label}")
    return True


def _collect_repo_files() -> tuple[list[str], list[str]]:
    """Return `(scannable_files, unreadable_entries)` using NUL-delimited `git ls-files -z`.

    Using `-z` preserves non-ASCII filenames (e.g. `docs/café.md`) instead of C-quoting them,
    and any listed regular path that cannot be opened is reported as a failure rather than skipped.
    """
    proc = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        capture_output=True,
        check=True,
    )
    files: list[str] = []
    unreadable: list[str] = []
    for raw in proc.stdout.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        full = ROOT / rel
        if full.is_symlink() or full.is_dir():
            continue
        if full.is_file():
            try:
                with full.open("rb"):
                    pass
                files.append(rel)
            except OSError:
                unreadable.append(rel)
        elif not full.exists():
            # Deleted in working tree (staged/unstaged removal) is fine; anything else is unreadable
            continue
        else:
            unreadable.append(rel)
    return files, unreadable


def main() -> int:
    parser = argparse.ArgumentParser(description="CCOPS Unified CI Gate")
    parser.add_argument("--fast", action="store_true", help="Run standard fast local gate.")
    parser.add_argument("--fuzz", action="store_true", help="Include Stage-0 dogfood_fuzz.py.")
    parser.add_argument("--fuzz-iters", type=int, default=500)
    parser.add_argument("--fuzz-seed", type=int, default=0)
    parser.add_argument("--live-openshell", action="store_true", help="Run live OpenShell sandbox checks.")
    args = parser.parse_args()

    py = sys.executable
    all_ok = True

    all_ok &= _run("Audit Repro SHA-256 Tamper Lock", [py, "tests/audit_lock.py", "check"])

    files_to_scan, unreadable_files = _collect_repo_files()
    if unreadable_files:
        print("\n=== [CI GATE] Privacy & Secret Leak Scan ===")
        for bad in unreadable_files:
            print(f"[FAIL] Listed repository file could not be opened: {bad}")
        all_ok = False
    else:
        all_ok &= _run("Privacy & Secret Leak Scan", [py, "tests/privacy_scan.py", *files_to_scan])

    openshell_bin = shutil.which("openshell")
    policies = sorted((ROOT / "openshell").glob("*.yaml"))
    if openshell_bin and policies:
        for pol in policies:
            all_ok &= _run(f"OpenShell Policy Lint ({pol.name})", [openshell_bin, "policy", "lint", str(pol)])
    elif policies:
        print("\n=== [CI GATE] OpenShell Policy Lint ===")
        print("[SKIP] openshell CLI not on PATH")

    all_ok &= _run("Pytest Suite", [py, "-m", "pytest", "-c", "pytest.ini", "-v"])

    if args.fuzz:
        all_ok &= _run(
            "Stage-0 Adversarial Fuzzer",
            [py, "tests/dogfood_fuzz.py", "--iters", str(args.fuzz_iters), "--seed", str(args.fuzz_seed)],
        )

    if args.live_openshell:
        sec_script = ROOT / "scripts" / "test-openshell-security.sh"
        all_ok &= _run("Live NVIDIA OpenShell Security Proof", ["bash", str(sec_script)])

    print("\n" + ("CI GATE: ALL PASSED" if all_ok else "CI GATE: FAILED"))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
