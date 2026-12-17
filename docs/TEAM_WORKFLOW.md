# CCOPS Team Workflow, Cross-Domain Rules & PR Review Protocol

Short, enforceable rules for our 3-person team (`@ChinoCappuchino`, `@Xenocideplayer`, `@keebler3232`) shipping **CCOPS / ClawOps** by **Thursday, Dec 24, 2026 at 09:59 EET**.

---

## 1. Domain Ownership (`.github/CODEOWNERS`)

| Owner | Domain | Primary Paths |
| :--- | :--- | :--- |
| **`@ChinoCappuchino`** | Security Core, OpenShell, Gatekeeper, Adapters, Fixer | `openshell/`, `clawops/gatekeeper.py`, `clawops/node_agent.py`, `clawops/scrubber.py`, `clawops/triage/`, `clawops/updater.py`, `clawops/adapters/`, `deploy/`, `tests/ci_gate.py`, `tests/dogfood_fuzz.py` |
| **`@Xenocideplayer`** | Security Auditing, Repro Tests, Sim, R710 Hardware | `tests/audit*_repro.py`, `tests/audit_lock.py`, `tests/privacy_scan.py`, `tests/test_audit_tools.py`, `tests/fixtures/`, `docs/AUDIT_LOG.md`, `sim/`, `pytest.ini` |
| **`@keebler3232`** | Operator UX, Rich TUI, CLI, OpenClaw/Discord, Demo & Docs | `clawops/tui.py`, `clawops/cli.py`, `openclaw/`, `README.md`, `docs/DEMO_SCRIPT.md`, `docs/DEV_SUBMISSION_DRAFT.md` |

---

## 2. Cross-Domain Code Rules

1. **Single-Domain PRs by Default:** Keep every PR inside one owner's paths so reviews stay small and fast (`< 10 min`).
2. **Contract-First Handshake:** Whenever a feature spans two domains (for example, `tui.py` needs a new field from `GatekeeperVerdict`, or `sim/homelab_sim.py` adds a new fault endpoint for an adapter):
   - Agree on the exact JSON / Pydantic schema first (short Discord note or GitHub issue).
   - **Prefer two sequential PRs:** Domain Owner A lands the schema/provider PR first → Domain Owner B rebases and lands the consumer PR.
   - If a **single cross-domain PR** is genuinely required, **every touched domain owner must approve** before merging.
3. **Hard Security-Boundary Rule:** Any PR touching `openshell/*`, `clawops/gatekeeper.py`, `clawops/node_agent.py`, `clawops/scrubber.py`, `clawops/updater.py`, or `clawops/adapters/idrac.py` **always requires `@ChinoCappuchino` + `@Xenocideplayer` review** before merge.
4. **Locked Audit Tests Are Read-Only to Fix PRs:**
   - Once `@Xenocideplayer` confirms an audit repro test fails **RED** and locks it with `python tests/audit_lock.py lock tests/audit<N>_repro.py`, Fix PRs **never** edit, skip, or weaken that test.
   - Only `@Xenocideplayer` may legitimately update/re-lock an audit test, recording the reason in `docs/AUDIT_LOG.md`.
5. **AI-Tool Guardrails:**
   - Security-critical implementations and fixes stay under `@ChinoCappuchino` + `@Xenocideplayer` audit review.
   - UX/TUI/docs PRs ship fast as long as CI passes and zero security-core files are modified.

---

## 3. PR Review Protocol

### Step A — Automated Gate (Mandatory Before Requesting Review)
Run locally before pushing:
```bash
uv run python tests/ci_gate.py --fast --fuzz
```
GitHub Actions (`.github/workflows/ci.yml`) automatically verifies:
- `tests/audit_lock.py check` (SHA-256 tamper lock)
- `tests/privacy_scan.py` (zero leaked LAN/tailnet IPs, MACs, Service Tags, tokens)
- `pytest -v` (unit + audit repro + audit tool suites)
- `tests/dogfood_fuzz.py --iters 500` (Stage-0 adversarial fuzzer)

### Step B — Human Reviewer 5-Point Checklist
Reviewers verify the 5 invariants automation alone cannot judge:
1. **Diff Scope:** `git diff --stat` matches the checked domain boxes in `.github/pull_request_template.md`.
2. **Trust-Boundary Integrity (Security/Adapter PRs):**
   - Zero `shell=True` subprocess calls.
   - Zero power, reset, BIOS, or firmware mutation code in read-only hardware adapters.
   - Fail-closed behavior on timeout, parse error, or offline LLM/dependency.
   - Matching L7 REST rules in `openshell/*.yaml` for any new endpoint (linted via `openshell policy lint`).
3. **Real-Oracle Testing:** New bugs/features are tested against real oracles (real `openshell policy lint`, real `git`/symlink swap, real HTTP/`HomelabSim`, sanitized R710 `ipmitool` captures)—no fake mock assertions.
4. **Zero-Waste Resource Posture:** Healthy idle polling makes `0` LLM calls; Tier-1 triage (`qwen2.5:1.5b`) and Gatekeeper (`qwen2.5:3b`) stay pinned to CPU (`num_gpu: 0`).
5. **Privacy Hygiene:** No real LAN IPs, tailnet IPs, MACs, Dell Service Tags, Headscale domains, or tokens in code, fixtures, screenshots, or commit messages. Raw hardware captures stay in gitignored `captures/raw/`.

---

## 4. Branching, PR-Only & Freeze Rules

- **PR-Only / No Self-Merge:** Always push to a feature branch and open a Pull Request—**never push directly to `main` and never merge your own PR**. Every PR stays open until reviewed and merged by a teammate (and required `CODEOWNERS`).
- **Branch Naming:** `feat/p1-*` (Security Core), `audit/*` or `feat/p2-*` (Audit/Sim/R710), `feat/p3-*` (UX/TUI/Discord/Docs), `fix/*` (Audit/Bug Fixes).
- **Merge Method:** Reviewers **squash-and-merge** approved PRs into `main` for a clean, readable history. Never force-push `main`.
- **Feature Freeze — Day 5 (Monday, Dec 21):** After Dec 21, only audit/bug fixes, privacy scrubs, docs, and demo recording polish merge into `main`.
- **Submission Target — Day 7 (Wednesday, Dec 23):** Publish DEV post + OpenShell feedback survey with a full 24-hour buffer ahead of **Dec 24, 09:59 EET**.
