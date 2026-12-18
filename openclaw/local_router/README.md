# ClawCenterOPS (CCOPS) local simulator router

Start with the [CPU demo](../../README.md#try-natural-language-on-a-cpu). This optional adapter runs on the operator's machine. The guest needs only the existing simulator image. The project dependencies and default Ollama profile stay unchanged.

The [BGE small English model](https://huggingface.co/BAAI/bge-small-en-v1.5) compares a single question with short descriptions of the simulator tools. The router asks for clarification if the best cosine similarity is below 0.70 or its lead is below 0.025. These are heuristic thresholds. Even a confident match can be wrong. The adapter formats actual simulator output and holds on missing or stale readings. It cannot summarize conversation history. Use short sessions and ask standalone questions.

| Try asking | Expected result |
| --- | --- |
| How is the fleet doing? | Health, uplink and power |
| Why is node 7 critical? | Expired key and offline peer |
| Which servers are unreachable? | Offline peer inventory |
| Show the pending packages | Pending counts |
| Are any disks failing? | Storage health |
| Is the UPS on battery? | Power source |
| Which of nodes 1 through 8 could we patch? | Review groups only |
| What happened on the last rollout? | Synthetic action history |
| Can I see the approval card? | Unsent preview |

The router accepts a single numbered node or an ascending range from 1 to 8. It declines unsupported selections and never interpolates free text into a command. Its only tool call is the guest's `/usr/local/bin/clawops sandbox-query` with a fixed query or validated digits. This restriction applies to this adapter. OpenClaw's general exec tool can run other commands. Keep the sandbox disposable and do not connect live credentials, hardware, Discord or state stores.

## Connect OpenClaw

Use the [gateway setup](../../README.md#connect-a-dedicated-test-gateway) with this provider in place of the Ollama step. You need a running OpenShell gateway with the simulator image and a dedicated test installation of OpenClaw with the matching OpenShell plugin. The lab used OpenClaw 2026.12.13 and OpenShell 0.1.12. Do not use a production profile.

1. From the repository root, activate the demo environment and create a fresh private test profile in an isolated shell. Keep this shell open. The generator starts with [the simulator profile](../openclaw.simulator.json5), resolves the skill and policy paths and references the secret by environment variable. The [supervisor profile](../openclaw.json5) stays separate.

```sh
. scratch/router-env/bin/activate
umask 077
export OPENCLAW_HOME="$(mktemp -d)"
export OPENCLAW_STATE_DIR="$OPENCLAW_HOME/state"
export OPENCLAW_CONFIG_PATH="$OPENCLAW_HOME/openclaw.json"
# Install the matching plugin in this fresh state before loading its configuration.
openclaw plugins install @openclaw/openshell-sandbox@2026.12.13
export CCOPS_ROUTER_TOKEN="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m openclaw.local_router profile > "$OPENCLAW_CONFIG_PATH"
```

2. The example pins the [official OpenShell plugin](https://docs.openclaw.ai/gateway/openshell) to the lab version. Match the plugin to your installed OpenClaw release. Check the image reference and confirm the generated policy path points to `openclaw/simulator-policy.yaml`. This guest needs no network endpoints. Keep `workspaceAccess` set to `none`, execution in the sandbox, automatic provider forwarding off and elevation disabled. The provider listens only on the host loopback interface. Keep the token private.

```sh
openclaw config validate
openclaw skills info clawops-simulator --json
openclaw sandbox explain --json
python -m openclaw.local_router serve &
router_pid=$!
```

3. Wait for the listening message. Choose a fresh session ID and use it throughout. An old guest can retain its previous policy. The first request provisions the sandbox and should hold until the operator publishes a sample.

```sh
openclaw agent --local --session-id ccops-demo --message "How is the fleet doing?"
openclaw sandbox list
openshell sandbox list
```

4. In a separate operator terminal, set `SANDBOX_NAME` to the matching test guest. Confirm there are no network endpoints in the effective policy before starting the publisher. It refreshes every 15 seconds. Processes with write access can forge the synthetic feed.

```sh
openshell policy get --full "$SANDBOX_NAME"
openshell sandbox exec --no-tty "$SANDBOX_NAME" -- clawops sandbox-feed --scenario normal
```

5. In the original shell, try the node inspection and preview.

```sh
openclaw agent --local --session-id ccops-demo --message "Why is node 7 critical?"
openclaw agent --local --session-id ccops-demo --message "Update nodes 1-8"
```

6. Verify the six reviewable nodes, read-only node 4 and critical node 7. Stop the publisher, check that it stopped inside the guest and wait more than 45 seconds. Repeat the preview to verify the hold. Restart with `--scenario outage` and then `normal` to check the site hold and recovery. Closing the operator client can leave a publisher running. Stop the test guest if needed before starting another publisher.

7. Stop the test provider with `kill "$router_pid"`, stop the dedicated test guest with `openshell sandbox stop "$SANDBOX_NAME"` in its operator terminal and exit the isolated shell. Keep private profiles and session logs out of Git.

## Check a checkout

Run from the repository root after the CPU demo setup.

```sh
CCOPS_MODEL_DIR=scratch/ccops-bge python -m unittest -v openclaw.test_local_router
```

The model test exercises 27 development examples. With the variable unset, the other tests use no model or external connection. Only `fetch` downloads assets. It pins a model revision and checks both SHA-256 digests. Use `--model-dir PATH` before the subcommand for another private cache.
