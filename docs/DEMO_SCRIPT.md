# ClawCenterOPS operator demo

Use a combined checkout as described in the [README](../README.md). Run `uv run clawops chat --demo` in a terminal at least 100 columns wide. Start a fresh session so the initial readings match. Keep the offline label visible. Hide personal paths, scrollback, other chats and credentials.

The two-minute local review cut replays the synthetic console output in a split-screen layout with captions. The table gives the same sequence for a live rehearsal. The simulated commands can be used in any order.

| Time | Request | What to show |
| --- | --- | --- |
| 0:00 | `show pending updates` | Six rows report 25 pending packages. |
| 0:08 | `update nodes 1-8` | Six rows need review. Row 4 is read-only and row 7 is critical. |
| 0:16 | `why is node 7 critical?` | Headscale reports an expired key and an offline peer. |
| 0:24 | `show offline nodes` | An offline peer is distinct from the service reporting it. |
| 0:29 | `check node 4` | Read the simulated R710 temperature, power and fan speed. |
| 0:36 | `show storage` | Check the RAID controller and workstation SSD readings. |
| 0:43 | `disk` | Simulate a drive failure. Row 1 changes to degraded. |
| 0:49 | `check node 1` | A failed disk and degraded volume explain the change. |
| 0:56 | `update nodes 1-3` | Only 2 and 3 remain in the review group. |
| 1:03 | `wan` | Switch to WAN2. The site goes on hold. |
| 1:08 | `ups` | Switch to battery. The banner shows both conditions. |
| 1:13 | `show power` | Read the 72% charge and estimated 18 minutes remaining. |
| 1:19 | `update nodes 2-5` | Healthy machines are on hold. The controller stays read-only. |
| 1:27 | `history` | The seeded history shows a deferral and a restored canary. |
| 1:34 | `card` | Inspect an unsent gate review with no raw commands or host names. |
| 1:41 | `card deny` | A simulated denial preserves the block. |
| 1:47 | `scope` | Switch the recorded sample verdict to out of scope. |
| 1:52 | `card approve` | Chat cannot authorize the change. No update or message was sent. |

Finish with `quit`. To see the JSON payload separately, run `uv run clawops chat --demo --discord-preview review`. This starts another synthetic session. Live OpenClaw, OpenShell and Discord evidence requires a separately verified recording with sanitized data.

## Optional interactive walkthrough

Open `openclaw/console.html` locally and choose **Inspect node 7**. Enter `update nodes 1-8`, select **Readings** and repeat the request. Verify that the first preview expired, the uplink is unknown and the controller and mesh need fresh readings. Restore **Readings**. Nothing should run. The terminal equivalent is `missing`. This is a separate synthetic scenario from the recorded cut.
