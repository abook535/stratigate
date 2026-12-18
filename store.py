"""The gateway's record of what its gates did.

The policy engine (TMSPL) keeps everything it decides from in the process and
reads nothing back. It hands its host a document each time a record changes:
a session, an execution, a call, a bundle, a policy version. `Store` is the
gateway's memory for those documents (`tmspl.memory.Memory`), in SQLite, and
the place the operator's pages read from.

WHAT THIS IS NOT: a way to resume. A gate that restarts starts with no
sessions, whatever is in this file (dev-note 0011, decision 1). What survives
is the record: the ledger, the sessions that were open, the policy versions.

Each process start is a new RUN. The engine numbers its calls from 1 in every
run, so a row is keyed by (run, id) and an earlier run's rows are never
overwritten by a later one's.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import callers
from storeselect import db_path, dev_mode, in_memory  # noqa: F401

_SCHEMA = """
CREATE TABLE IF NOT EXISTS docs (
    kind TEXT NOT NULL,
    run  TEXT NOT NULL,
    id   TEXT NOT NULL,
    session_id TEXT,
    saved_at REAL NOT NULL,
    doc  TEXT NOT NULL,
    PRIMARY KEY (kind, run, id)
);
CREATE INDEX IF NOT EXISTS idx_docs_session ON docs(kind, session_id);

CREATE TABLE IF NOT EXISTS calls (
    run  TEXT NOT NULL,
    seq  INTEGER NOT NULL,
    ts   REAL,
    session_id TEXT,
    execution_id TEXT,
    tool TEXT,
    kind TEXT,
    verdict TEXT,
    ok   INTEGER,
    doc  TEXT NOT NULL,
    PRIMARY KEY (run, seq)
);
CREATE INDEX IF NOT EXISTS idx_calls_session ON calls(session_id);
CREATE INDEX IF NOT EXISTS idx_calls_tool ON calls(tool);
"""


def make_store() -> "Store":
    """The store the server should run with: an in-memory database when
    in_memory() is true (see it for the selecting env vars), else a SQLite
    file at db_path()."""
    return Store(":memory:") if in_memory() else Store(db_path())


def _make_private(path: str) -> None:
    """Make the database file readable by this user only (0600).

    The call record is an AUDIT LOG OF REAL VALUES: it holds every argument
    and result as the upstream saw them, including what the policy hides
    from the model (hide_params, inject_args, redact_result, the values
    behind stand-ins). It has to: injected arguments and requirements are
    resolved from it. So whoever can read this file can read those values
    (security review 2026-12-08, finding 4), and the file is kept private.
    SQLite gives its -wal and -shm files the mode of the main file.

    A file that cannot be made private is still used, and said so loudly:
    refusing to start would take the gateway down over a mode bit.
    """
    if path == ":memory:" or path.startswith("file:"):
        return
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        if stat.S_IMODE(os.stat(path).st_mode) != 0o600:
            os.chmod(path, 0o600)
    except OSError as exc:
        print(f"stratigate: WARNING: the call record {path} could not be "
              f"made private ({exc}). It holds the real values of everything "
              "the policy hides from the model.", file=sys.stderr)


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        self.run = f"{int(time.time())}-{uuid.uuid4().hex[:8]}"
        _make_private(self.path)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        # session id -> the caller that opened it, for this run
        self.owners: dict[str, str] = {}
        with self._lock:
            if self.path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def probe(self) -> None:
        """Ask the database one question whose cost never grows, so that a
        store that will not answer raises here. Readiness polls this every
        few seconds: it must not read the records themselves (security
        review 2026-12-08, finding 27g)."""
        with self._lock:
            self._conn.execute("SELECT 1").fetchone()

    # ---- the saves TMSPL makes (tmspl.memory.Memory) -------------------------

    def _save(self, kind: str, doc: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO docs VALUES (?,?,?,?,?,?)",
                (kind, self.run, str(doc.get("id")),
                 doc.get("session_id") if kind != "session" else doc.get("id"),
                 time.time(), json.dumps(doc, default=str)))
            self._conn.commit()

    def save_session(self, doc: dict) -> None:
        # Whoever is calling when a session is FIRST saved opened it, and is
        # written on every later save of it, whoever caused that one.
        sid = str(doc.get("id"))
        owner = self.owners.get(sid)
        if owner is None:
            owner = callers.current_caller()
            if owner is not None:
                self.owners[sid] = owner
        self._save("session", {**doc, "caller": owner} if owner else doc)

    def save_execution(self, doc: dict) -> None:
        self._save("execution", doc)

    def save_bundle(self, doc: dict) -> None:
        self._save("bundle", doc)

    def save_policy_version(self, doc: dict) -> None:
        self._save("policy_version", doc)

    def save_call(self, doc: dict) -> None:
        # the caller whose request this entry was made in, when there is one
        caller = callers.current_caller()
        if caller is not None:
            doc = {**doc, "caller": caller}
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO calls VALUES (?,?,?,?,?,?,?,?,?,?)",
                (self.run, int(doc.get("seq") or doc.get("id") or 0),
                 doc.get("ts"), doc.get("session_id"), doc.get("execution_id"),
                 doc.get("tool"), doc.get("kind"), doc.get("verdict"),
                 int(bool(doc.get("ok"))), json.dumps(doc, default=str)))
            self._conn.commit()

    # ---- what the operator's pages read ---------------------------------------

    def _docs(self, kind: str, where: str = "", params: tuple = ()) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT run, doc FROM docs WHERE kind=?" + where
                + " ORDER BY saved_at, rowid", (kind, *params)).fetchall()
        return [{**json.loads(r["doc"]), "run": r["run"]} for r in rows]

    def fetch_sessions(self, include_closed: bool = True) -> list[dict]:
        """Sessions of THIS run. An earlier run's sessions ended with it."""
        return [d for d in self._docs("session", " AND run=?", (self.run,))
                if include_closed or d.get("status") == "open"]

    def fetch_executions(self, session_id: str) -> list[dict]:
        return self._docs("execution", " AND session_id=?", (session_id,))

    def fetch_bundles(self, session_id: str) -> list[dict]:
        return self._docs("bundle", " AND session_id=?", (session_id,))

    def fetch_policy_versions(self) -> list[dict]:
        """Every policy version this file has seen, oldest first, once each."""
        seen: dict[str, dict] = {}
        for doc in self._docs("policy_version"):
            seen.setdefault(doc["id"], doc)
        return list(seen.values())

    def fetch_calls(self, *, session_id: str | None = None,
                    execution_id: str | None = None, tool: str | None = None,
                    verdict: str | None = None, limit: int = 20,
                    offset: int = 0) -> tuple[list[dict], int]:
        """(rows, total) for the given filters, oldest first, across runs."""
        clauses, params = [], []
        for column, value in (("session_id", session_id),
                              ("execution_id", execution_id),
                              ("tool", tool), ("verdict", verdict)):
            if value:
                clauses.append(f"{column}=?")
                params.append(value)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            total = self._conn.execute(
                "SELECT COUNT(*) FROM calls" + where, params).fetchone()[0]
            rows = self._conn.execute(
                "SELECT run, doc FROM calls" + where
                + " ORDER BY ts, rowid LIMIT ? OFFSET ?",
                (*params, limit, offset)).fetchall()
        return [{**json.loads(r["doc"]), "run": r["run"]} for r in rows], int(total)
