"""Run from the repository root with python -m openclaw.local_router."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from .model import Encoder, assets
from .provider import ROOT, profile, render, serve
from .routing import CLARIFY, DESCRIPTIONS, select


def demo(query, scenario):
    if query is None:
        return CLARIFY
    with tempfile.TemporaryDirectory() as directory:
        env = dict(os.environ, CLAWOPS_SIM_DIR=directory)
        cli = [sys.executable, "-m", "clawops.cli"]
        subprocess.run([*cli, "sandbox-feed", "--once", "--scenario", scenario],
                       env=env, check=True, stdout=subprocess.DEVNULL)
        result = subprocess.run([*cli, "sandbox-query", query], env=env, capture_output=True, text=True)
        return render(result.stdout if result.returncode == 0 else result.stderr)


def main():
    parser = argparse.ArgumentParser(description="ClawCenterOPS local simulator tools")
    parser.add_argument("--model-dir", type=Path, default=ROOT / "scratch/ccops-bge")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("fetch", help="Download and verify the pinned ONNX model and tokenizer")
    commands.add_parser("profile", help="Print an isolated OpenClaw configuration template")
    commands.add_parser("serve", help="Run the authenticated loopback provider")
    ask = commands.add_parser("demo", help="Try a synthetic request without a gateway")
    ask.add_argument("question")
    ask.add_argument("--scenario", default="normal",
                     choices=("normal", "battery", "wan2", "disk", "outage", "missing"))
    args = parser.parse_args()
    if args.action == "profile":
        print(json.dumps(profile(), indent=2))
    elif args.action == "fetch":
        assets(args.model_dir, fetch=True)
        print(f"Verified BGE files in {args.model_dir}")
    else:
        rank = Encoder(args.model_dir).ranker(DESCRIPTIONS)
        if args.action == "serve":
            serve(rank, os.environ.get("CCOPS_ROUTER_TOKEN", ""))
        else:
            print(demo(select(args.question, rank), args.scenario))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, ImportError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
