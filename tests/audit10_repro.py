"""Audit 10 repro (re-audit of PR 7, ba69ea5): the new PEM regex is quadratic.

Oracle: the real redact_text() with a wall-clock bound, same style as the Audit 2 ReDoS case (S7).
`_PEM_PRIVATE_KEY_RE` uses `[\\s\\S]*?` up to an END marker; with many BEGIN markers and no END
every BEGIN rescans to the end of the input (O(n^2)): 20000 markers took ~48 s. Log text is
attacker-influenced (and logs get truncated), so one hostile line stalls the collector.
"""
import time

from clawops.scrubber import redact_text


def test_s12_unterminated_pem_markers_do_not_stall_the_scrubber():
    hostile = "-----BEGIN PRIVATE KEY-----\n" * 6000  # about 170 KB, no END marker
    started = time.monotonic()
    redact_text(hostile)
    elapsed = time.monotonic() - started
    assert elapsed < 1.5, f"redact_text took {elapsed:.1f}s on 6000 unterminated PEM markers (quadratic)"
