"""Text from a device or a remote node, made safe to store and print.

Order matters: terminal escape sequences and invisible format characters (zero-width spaces, joiners, bidi marks) are
removed first, so `pass<ZWSP>word=...` becomes `password=...` and is then caught by the scrubber and the injection check.
Replacing them with spaces instead would split the word and let it through.
"""

from __future__ import annotations

import re
import unicodedata

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")


def clean_text(value: object, limit: int = 300, *, keep_newlines: bool = False) -> str:
    """No lone surrogates, no escape sequences, no invisible format characters, no control characters, bounded."""
    text = str(value).encode("utf-8", "replace").decode("utf-8")
    text = _ANSI.sub("", text)
    out = []
    for c in text:
        if unicodedata.category(c) == "Cf":
            continue
        if c.isprintable() or (keep_newlines and c == "\n"):
            out.append(c)
        else:
            out.append(" ")
    return "".join(out)[:limit]
