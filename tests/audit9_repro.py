"""Audit 9 repro (re-audit of the fixed scrubber, a2e21e6): credential shapes the fix still misses.

Oracle: the real redact_text(). redact_text returns (text, count); a secret that survives in the
text with count 0 is a leak. All fake values. See docs/AUDIT_LOG.md rows S9-S11.
"""
import pytest

from clawops.scrubber import redact_text

CASES = {
    "S9_url_userinfo": ("curl https://admin:pw12345xyz@proxmox.internal:8006/api2", "pw12345xyz"),
    "S10_pem_private_key": ("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQE\n-----END PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQE"),
    "S11a_jwt": ("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123_-xyz", "eyJzdWIiOiIxMjM0NTY3ODkwIn0"),
    "S11b_aws_access_key": ("key AKIAABCDEFGHIJKLMNOP in log", "AKIAABCDEFGHIJKLMNOP"),
}


@pytest.mark.parametrize("name", list(CASES))
def test_credential_shape_is_redacted(name):
    text, secret = CASES[name]
    out = redact_text(text)
    out = out[0] if isinstance(out, tuple) else out
    assert secret not in out, f"{name}: secret survived redaction: {out!r}"
