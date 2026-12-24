#!/usr/bin/env python3
"""Render gitignored openshell/policy.local*.yaml from config/clawops.local.yaml and lint both."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from clawops.config import load_config
from clawops.local_policy import render_policy_yaml


def main() -> int:
    parser = argparse.ArgumentParser(description="Render & lint local OpenShell policies")
    parser.add_argument(
        "--config",
        type=Path,
        default=ROOT / "config" / "clawops.local.yaml",
        help="Path to local ClawOps YAML config",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=ROOT / "openshell",
        help="Output directory for gitignored policy.local*.yaml files",
    )
    parser.add_argument(
        "--skip-lint",
        action="store_true",
        help="Explicitly skip openshell policy lint (otherwise fail closed when CLI is missing)",
    )
    args = parser.parse_args()

    cfg = load_config(args.config)
    args.out_dir.mkdir(parents=True, exist_ok=True)

    normal_path = args.out_dir / "policy.local.yaml"
    lockdown_path = args.out_dir / "policy.local-wan2-lockdown.yaml"

    normal_path.write_text(render_policy_yaml(cfg, lockdown=False), encoding="utf-8")
    lockdown_path.write_text(render_policy_yaml(cfg, lockdown=True), encoding="utf-8")
    print(f"Wrote {normal_path}")
    print(f"Wrote {lockdown_path}")

    if args.skip_lint:
        print("[WARN] --skip-lint specified; skipping openshell policy lint")
        return 0

    openshell_bin = shutil.which("openshell")
    if openshell_bin:
        for path in (normal_path, lockdown_path):
            proc = subprocess.run(
                [openshell_bin, "policy", "lint", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                print(f"[FAIL] openshell policy lint {path}:\n{proc.stdout}\n{proc.stderr}", file=sys.stderr)
                return 1
            first_line = ((proc.stdout or "").strip().splitlines() or [f"linted {path}"])[0]
            print(f"[PASS] {first_line}")
    else:
        print(
            "[FAIL] openshell binary not on PATH (fail-closed); install openshell or pass --skip-lint",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
