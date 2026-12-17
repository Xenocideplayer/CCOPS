# Summary

# Owned Files
- [ ] security core
- [ ] tests/audit
- [ ] TUI/docs

# Checklist
- [ ] uv run python tests/ci_gate.py --fast --fuzz passes
- [ ] No audit*_repro.py assertions weakened
- [ ] No real LAN IPs, Service Tags, MACs or tokens in diff
- [ ] No power/BIOS/firmware mutation added
