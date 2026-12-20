"""Find a program on PATH without ever looking in the current directory.

shutil.which on Windows tries the current directory first (and Python 3.11 offers no switch), so a file named
openshell.bat dropped in the folder clawops runs from would be found and executed. This looks only at PATH entries
that are absolute, so it cannot be steered by where the program was started.
"""
from __future__ import annotations

import os
import sys


def which(name: str) -> str | None:
    if os.path.basename(name) != name or not name:
        return None
    exts = [""]
    if sys.platform == "win32":
        exts = [e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if e]
        if os.path.splitext(name)[1].upper() in (e.upper() for e in exts):
            exts = [""]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip().strip('"')
        if not folder or not os.path.isabs(folder):
            continue
        for ext in exts:
            candidate = os.path.join(folder, name + ext)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None
