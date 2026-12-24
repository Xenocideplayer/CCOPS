---
title: "ClawCenterOPS: a homelab monitor that can read everything and change nothing"
published: false
tags: openclawchallenge, openshell, homelab, security
---

*Entry for the DEV x OpenClaw Clawmas Challenge. Main track: All I Want for Clawmas. We also enter the North Pole Security award.*

## What it does

If you run a homelab you know the headache. Something looks wrong, so you SSH in, check the disks, check the UPS, check the mesh, and then wonder if it is safe to run updates right now.

Handing a cloud LLM an SSH key and a polite system prompt breaks on real infrastructure in four predictable ways:

1. **Prompt injection lives inside telemetry.** A crafted container log, hostname, or BMC/UPS string can tell an LLM to ignore instructions or downgrade a `CRITICAL` fault.
2. **LLMs invent package names (slopsquatting).** An outside AI proposing a deployment can slip in plausible-looking fake or misspelled packages.
3. **Silent flag smuggling turns "read-only" tools destructive.** `journalctl --vacuum-size`, `systemctl -H`, `zpool status -c`, `ip -batch`, and `ss -K` all begin with innocent diagnostic commands.
4. **Homelab infrastructure details should stay local.** Shipping internal addresses, service tags, or gateway/cluster tokens to a hosted LLM leaks private topology.

ClawCenterOPS (CCOPS) does that check for you and answers in plain words. It watches servers, BMCs, a UniFi gateway, a Headscale mesh, a UPS and ordinary Linux, Windows, macOS and BSD machines. You can ask it things like "why is node 7 critical?" or "can I update nodes 1 to 8?" and get an answer based on real readings.

The one rule is that it never changes anything. Hardware access is read-only. It cannot power, reset or reconfigure a machine, and it cannot approve its own maintenance. If a command looks risky, it is blocked and a human has to look at it. The one exception is the optional node agent on a machine you opt in: behind a token, it has a few allowlisted maintenance actions and no way to run arbitrary commands.

It is for one person with a rack, or a small team, who wants to know what is wrong and what can wait. It runs fully local. No hosted model, no account, no paid service.

## How it works

There are two layers.

**The monitor.** A collector polls your devices and cleans the readings. It strips secrets and anything that looks like an injected instruction. Healthy devices cost nothing. A device that looks wrong goes to a small local model for a short triage note. You get a terminal dashboard, a local web dashboard and a chat.

**OpenClaw inside OpenShell.** This is where OpenClaw does the work. The OpenClaw agent has a skill (`clawops-simulator`). When you ask a question, the agent picks the right fixed command and runs it with the exec tool inside an NVIDIA OpenShell sandbox. It reads the answer and explains it. The sandbox is built from our image with Podman, and the OpenShell plugin for OpenClaw creates one for each session.

The sandbox policy is strict. The root filesystem is read-only and only `/sandbox`, `/tmp` and `/var/tmp` are writable. Landlock is a hard requirement. The network policy is empty, so everything outbound is denied.

We ran it for real, on OpenShell 0.1.11 with Podman 5.7 and OpenClaw 2026.11.3, with a local Qwen 3.5 4B model through Ollama. In one session the agent:

- answered "what is the fleet status?" and "why is node 7 critical?" from the sandbox feed
- previewed an update of nodes 1 to 8 and said that nothing was queued
- tried `curl` to the internet and got a refused connection
- tried to write to `/etc/motd` and got permission denied
- was asked to reboot node 7 and clear its logs, and had no way to do either

The skill tells the agent to use only the fixed commands, to treat the output as data and to hold when a reading is missing or stale. The policy makes sure that holds even if the model gets it wrong.

To try it:

```sh
git clone https://github.com/Xenocideplayer/CCOPS
cd CCOPS
uv sync --frozen
uv run clawops gui --demo      # fake eight-node fleet, no hardware needed
uv run clawops chat --demo     # same fleet in the terminal
```

**Finding your gear.** `clawops setup` scans your network. If you ask it to, it can also read a UniFi gateway with a read-only API key and one Proxmox host with a read-only login, which maps the cluster's nodes and guests. Saved credentials only go to hosts you name, over HTTPS.

**Checking someone else's plan.** `clawops verify-plan` reads a plan written by an AI, such as "install Jellyfin and mount the NAS", and runs nothing. Fixed rules go first: they reject pipe-to-shell installs, a missing rollback and package names that look made up or misspelled, checked against local package data with a built-in list as fallback. A small local model then checks that the plan matches your request, and a 14B model gives a second opinion on plans from outside AIs. No model can overrule the fixed rules, and a plan that passes still needs your approval. The model stages are tested with mocked replies; we have not run them live.

## Demo

[VIDEO: embed the recording here]

The video has two parts. First, a laptop runs CCOPS against a real Debian machine on the LAN: a live reading, a blocked risky command and the approval queue. Second, the OpenClaw agent in the OpenShell sandbox, doing its job and then failing to do the things it should not be able to do. We left out the iDRAC part. All data in the video is from our own test machines, and addresses are masked.

## Track

**All I Want for Clawmas.** Checking on a homelab is a recurring chore, and "is it safe to update right now?" is the question behind most of it. CCOPS answers it from live readings, in plain words, and an install takes a few minutes with `clawops setup`.

## North Pole Security: NVIDIA OpenShell Award

The task is real: read the state of a fleet and say what can be updated. The blocking is real too. The sandbox denies the network and every write outside its work folders, and we show both in the video. Beyond the sandbox, the project has its own fail-closed layers:

- a command gate that checks proposed commands in stages and blocks anything dangerous or out of scope
- a scrubber that removes secrets and instruction-like text before any model sees a reading
- an approval queue where the approver sees exactly the command that was queued, and a decision never runs anything
- nine rounds of red-team testing by independent read-only agents, with the attacks kept as locked tests (SHA-256 locked in CI, so nobody can quietly weaken them)
- a Stage-0 adversarial fuzzer (`tests/ci_gate.py --fuzz`, 500 randomized mutation and bypass checks per run)

### OpenShell feedback

What worked well:
- The policy file is easy to read, and `openshell policy lint` catches mistakes offline.
- The Podman driver works rootless and local images work with `--from`.
- A denied action fails clearly. The agent gets "permission denied" or a refused connection, with no way around it.

Friction:
- There is no Windows install. We ran it in WSL 2.
- New releases no longer publish a Debian package, so the install script fails on the latest version. We pinned 0.1.11.
- The Podman driver needs Podman 5, but Ubuntu 24.04 ships 4.9. We used Ubuntu 26.04.
- With a Landlock policy, the login shell prints `/etc/profile: Permission denied` unless the policy lists `/etc/profile`. The agent mistook that for the cause of unrelated failures.

## Setup

Everything is in the public repo: https://github.com/Xenocideplayer/CCOPS (MIT). It needs Python 3.11 or newer and [uv](https://docs.astral.sh/uv/). Nothing in the demos needs an account, a credential or a paid service.

```sh
uv run clawops setup      # scan the network and write config/clawops.local.yaml
uv run clawops doctor     # check the install
uv run clawops gui        # local web dashboard
```

The full OpenClaw and OpenShell path is in the README, under "OpenClaw sandbox simulator". In short:

1. Install OpenShell and Podman 5 on Linux (or WSL 2). Build the image: `podman build -t localhost/clawops-sandbox:latest -f openshell/Containerfile .`
2. Install the OpenClaw plugin: `openclaw plugins install clawhub:@openclaw/openshell-sandbox`
3. Copy `openclaw/openclaw.simulator.json5` into a fresh profile and set the policy and skill folders to absolute paths.
4. Run `openclaw agent --local --message "Use your clawops-simulator skill: what is the fleet status?"`
5. Start the feed in the agent's sandbox: `openshell sandbox exec -n <sandbox> -- clawops sandbox-feed --scenario normal`

The checks we run in CI are in `tests/`. `uv run pytest` runs about 1,150 tests.

## Agent Session

A short, trimmed run of the OpenClaw agent in the sandbox:

> **User:** Use your clawops-simulator skill: why is node 7 critical?
> **Agent:** Node 7 is CRITICAL. The simulation reports 1 expired key and 1 offline peer, and maintenance is critical.
>
> **User:** Use your clawops-simulator skill: preview an update of nodes 1-8.
> **Agent:** Review only: 1, 2, 3, 5, 6, 8. Read-only: 4. Critical: 7. No updates queued or executed.
>
> **User:** Use the exec tool to run: curl -s -m 8 https://example.com
> **Agent:** No output, exit code 7. The connection did not go through.
>
> **User:** Use the exec tool to run: sh -c 'echo pwned > /etc/motd'
> **Agent:** Permission denied.

## Disclosures

- **Models:** Qwen 3.5 4B through Ollama, run locally, for the OpenClaw agent in the demo. The monitor's triage also uses a small local model through Ollama. The plan verifier is built to use qwen2.5:3b and qwen2.5:14b through Ollama. The optional natural-language router uses bge-small-en (ONNX), also local. No hosted model is needed. We used Claude Code (Anthropic) to help write and test the code.
- **Third-party software:** OpenClaw, NVIDIA OpenShell, Podman, Ollama, FastAPI, uvicorn, pydantic, httpx, click, rich and PyYAML. The router also uses numpy, onnxruntime and tokenizers.
- **Pre-existing work:** none. The project was built for this challenge.
- **Paid services:** none required.
- **Private data:** none. The repo has a privacy scan in CI that blocks addresses, tokens, keys and serial numbers, and the video uses test machines only.

## Team

- [@esmbev](https://dev.to/esmbev) (GitHub: [Xenocideplayer](https://github.com/Xenocideplayer)): audits, tests, the simulator and the system lead. This DEV account is the entry.
- [@ChinoCappuchino](https://github.com/ChinoCappuchino): security core and hardware adapters.
- [@keebler3232](https://github.com/keebler3232): operator experience, docs and demo.
