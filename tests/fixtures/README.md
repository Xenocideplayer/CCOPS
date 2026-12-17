# Fixtures

Sanitized captures only (e.g. `r710_ipmi_sdr_temperature.txt`, from `ipmitool` on the real R710).

Before committing a capture:
1. Keep raw output in `captures/raw/` (git-ignored).
2. Replace IPs, MACs, Service Tags, hostnames, serial numbers and usernames with fixed fake values.
3. Run `python tests/privacy_scan.py <file>`; it must print `clean`.
4. Keep the original line layout so parsers see realistic output.
