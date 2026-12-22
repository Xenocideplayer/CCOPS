<!-- Draft for the DEV post. Replace [FILL] markers before publishing. -->
## Setup

Everything here runs offline on synthetic data. No account, credentials or paid service is needed.

**Repo:** https://github.com/Xenocideplayer/CCOPS (MIT). Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```sh
git clone https://github.com/Xenocideplayer/CCOPS
cd CCOPS
uv sync --frozen
uv run clawops chat --demo
```

Try: `status`, `update nodes 1-8`, `why is node 7 critical?`, `wan`, `ups`, `history`, `card`.

**Run the checks** (the same gate our CI runs):

```sh
uv run python tests/ci_gate.py --fast --fuzz   # audit-lock, privacy scan, tests, fuzzer
uv run python scripts/redteam-datacenter-sim.py --offline   # synthetic datacenter red team
```

**OpenClaw + OpenShell path** (the part shown in the video): build the sandbox image with `podman build -t localhost/clawops-sandbox:latest -f openshell/Containerfile .`, install the OpenShell plugin in an isolated OpenClaw profile, copy `openclaw/openclaw.simulator.json5`, point it at `openclaw/simulator-policy.yaml` (no outbound network), then follow the "Connect a dedicated test gateway" steps in the README. Live OpenShell results were run on Linux with OpenShell 0.1.12 and local Qwen2.5 models via Ollama (CPU only).

**Optional local router:** the README's "Try natural language on a CPU" section (ONNX bge-small-en, about 128 MiB, SHA-256 pinned).

**Disclosures**
- Models: Qwen2.5 (1.5B / 3B / 14B) via Ollama, run locally; bge-small-en (ONNX) for query routing. No hosted model is required.
- Third-party: OpenClaw, NVIDIA OpenShell, FastAPI, uvicorn, pydantic, httpx, click, rich.
- Pre-existing work: [FILL: Chino to state the earlier MVP baseline and its date]. Process docs adapted from the NuMos project.
- AI assistance: [FILL: tools used, e.g. Claude, ChatGPT] for code, tests and audits; all changes reviewed by a human teammate.
- Test credentials: none needed.
