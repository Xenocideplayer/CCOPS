# Contributing

Ownership is in `.github/CODEOWNERS`. Do not edit another person's owned files without asking them. Open a PR; the owner reviews.

## Dogfooding loop

0. **Fuzz:** `uv run python tests/dogfood_fuzz.py --iters 500 --seed 0`
1. **Audit (read-only):** findings go in `docs/AUDIT_LOG.md` with `file:line`, trigger, invariant, severity.
2. **RED repro:** `tests/audit<N>_repro.py` against real oracles (real `openshell policy lint`, real sim, real fixtures). Confirm it fails, then SHA-256 lock it.
3. **Fix + CI gate:** `uv run python tests/ci_gate.py --fast --fuzz`. Never weaken a locked audit assertion.

## Privacy

No real LAN IPs, Service Tags, MACs, tokens or unsanitized captures in git. Raw captures go in `captures/raw/` (ignored); commit only sanitized fixtures.

## Safety

Hardware probes are read-only. No power, BIOS or firmware mutation code.
