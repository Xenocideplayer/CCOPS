"""Text from a device or a remote node, made safe to store and print.

Order matters. Terminal escape sequences, invisible format characters (zero-width spaces, joiners, bidi marks, variation
selectors, the combining grapheme joiner, blank-looking fillers) and control characters are all DELETED, not replaced by
spaces, and before anything is matched: `pass<ZWSP>word=...` and `ig<NUL>nore` become `password=...` and `ignore`, and are
then caught by the scrubber and the injection check. Replacing them with a space would split the word and let it through.
"""

from __future__ import annotations

import re
import unicodedata

# CSI and OSC in their 7-bit (ESC [ , ESC ]) and 8-bit (U+009B, U+009D) forms, character-set selection (ESC ( B) and the
# remaining two-character escapes. An unterminated OSC runs to the end of the text.
_ANSI = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|\x1b[()*+\-./][ -~]"
    r"|\x1b[@-Z\\-_]"
)

# Characters that print as nothing (or as a blank) but are not control characters. Category Cf is covered separately.
_BLANKS = frozenset(
    [0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0, 0x00AD, 0x061C]
    + list(range(0x180B, 0x1810)) + list(range(0xFE00, 0xFE10)) + list(range(0xE0100, 0xE01F0))
)


def is_invisible(ch: str) -> bool:
    """True for a character that shows as nothing or as a blank, other than an ordinary space or tab."""
    if ch in " \t":
        return False
    cat = unicodedata.category(ch)
    return ord(ch) in _BLANKS or cat in ("Cf", "Zs", "Zl", "Zp", "Co", "Cn") or (cat == "Cc" and ch != "\n")


def clean_text(value: object, limit: int = 300, *, keep_newlines: bool = False) -> str:
    """No lone surrogates, no escape sequences, no invisible or control characters, bounded."""
    text = str(value).encode("utf-8", "replace").decode("utf-8")
    for _ in range(4):                       # an escape sequence can be hidden inside another one
        stripped = _ANSI.sub("", "".join(c for c in text if not (ord(c) in _BLANKS or unicodedata.category(c) == "Cf")))
        if stripped == text:
            break
        text = stripped
    out = []
    for c in text:
        if c in "\r\t" or (c == "\n" and not keep_newlines):
            out.append(" ")
        elif c == "\n" or c == " ":
            out.append(c)
        elif is_invisible(c):
            continue
        elif c.isprintable():
            out.append(c)
        else:
            out.append(" ")
    return "".join(out)[:limit]
