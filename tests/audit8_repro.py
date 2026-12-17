"""Audit 8 repro: clawops/store.py leaks SQLite connections.

Oracle: the real StateStore. sqlite3.connect is wrapped only to REMEMBER every connection the
store opens (it still opens real ones), and we then ask each whether it is still open.
On Windows an open connection also blocks deleting the data dir (PermissionError WinError 32),
which is how it showed up in PR 6's operator tests. See docs/AUDIT_LOG.md row T1.
"""
import sqlite3

import clawops.store as store_mod
from clawops.store import StateStore


def still_open(conn):
    try:
        conn.execute("SELECT 1")
        return True
    except sqlite3.ProgrammingError:
        return False


# T1: store.py:81-96 `with self._connect() as conn:` commits but never closes, so every call
# leaves a connection (and its file handles, including the WAL) open until garbage collection.
def test_t1_store_closes_every_connection_it_opens(tmp_path, monkeypatch):
    opened = []
    real_connect = sqlite3.connect

    def tracking_connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        opened.append(conn)
        return conn

    monkeypatch.setattr(store_mod.sqlite3, "connect", tracking_connect)
    store = StateStore(tmp_path)
    store.record_action("t", "a", "ok", {})
    store.record_snapshot("t", "proxmox", "healthy", "s", {"metrics": {}})
    store.latest_snapshots()
    store.recent_actions()
    assert opened, "expected the store to open connections"
    leaked = sum(1 for c in opened if still_open(c))
    assert leaked == 0, f"{leaked} of {len(opened)} SQLite connections left open"
