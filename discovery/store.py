import json
import os
import sqlite3
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS inventory (id INTEGER PRIMARY KEY CHECK (id = 1), body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decisions (evidence_id TEXT, api TEXT, kind TEXT, reason TEXT, at TEXT, PRIMARY KEY (evidence_id, api));
CREATE TABLE IF NOT EXISTS reviews (finding TEXT PRIMARY KEY, status TEXT NOT NULL, comment TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS history (at TEXT, api TEXT, change TEXT);
"""


def now():
    return datetime.now(UTC).isoformat(timespec="microseconds")


class Store:
    schema = SCHEMA

    # a file path means SQLite, a postgresql:// address means PostgreSQL
    def __init__(self, where):
        self.where, self.failed, self.worked = str(where), None, 0
        self.postgres = self.where.startswith("postgresql://")
        if not self.postgres:
            Path(where).parent.mkdir(parents=True, exist_ok=True)
        self._do(*((s, ()) for s in self.schema.split(";") if s.strip()))

    def _open(self):
        if self.postgres:
            import psycopg
            from psycopg.rows import dict_row
            # looking up a stopped database takes seconds, so waiting callers share one failure
            if self.failed and time.monotonic() - self.failed[0] < 1:
                raise psycopg.OperationalError(self.failed[1])
            began = time.perf_counter()
            try:
                db = psycopg.connect(self.where, row_factory=dict_row, connect_timeout=2)
            except psycopg.OperationalError as e:
                # a slow attempt from before the last success says nothing about now
                if self.worked < began:
                    self.failed = time.monotonic(), str(e)
                raise
            self.failed, self.worked = None, time.perf_counter()
            return db
        db = sqlite3.connect(self.where)
        db.row_factory = sqlite3.Row
        return db

    def _sql(self, text):
        return text.replace("?", "%s") if self.postgres else text

    def _all(self, text, *args):
        with closing(self._open()) as db:
            return [dict(r) for r in db.execute(self._sql(text), args).fetchall()]

    # all or nothing
    def _do(self, *steps):
        with closing(self._open()) as db, db:
            for text, args in steps:
                db.execute(self._sql(text), args)

    def inventory(self):
        rows = self._all("SELECT body FROM inventory")
        return json.loads(rows[0]["body"]) if rows else None

    def save(self, inventory):
        old = {a["id"]: a["label"] for a in (self.inventory() or {"apis": []})["apis"]}
        new = {a["id"]: a["label"] for a in inventory["apis"]}
        changes = [(k, f"added as {v}") for k, v in new.items() if k not in old]
        changes += [(k, f"{old[k]} to {v}") for k, v in new.items() if k in old and old[k] != v]
        changes += [(k, "removed") for k in old if k not in new]
        self._do(("INSERT INTO inventory VALUES (1, ?) ON CONFLICT (id) DO UPDATE SET body = excluded.body", (json.dumps(inventory),)),
                 *(("INSERT INTO history VALUES (?, ?, ?)", (now(), k, c)) for k, c in changes))

    def decisions(self):
        return self._all("SELECT * FROM decisions ORDER BY at, evidence_id, api")

    def decide(self, evidence_id, api, kind, reason=""):
        steps = [("DELETE FROM decisions WHERE evidence_id = ? AND (api = ? OR kind = 'join')", (evidence_id, api))]
        if kind != "forget":
            steps.append(("INSERT INTO decisions VALUES (?, ?, ?, ?, ?)", (evidence_id, api, kind, reason, now())))
        self._do(*steps, ("INSERT INTO history VALUES (?, ?, ?)", (now(), api, f"{kind} {evidence_id}: {reason}")))

    def history(self, api):
        return self._all("SELECT * FROM history WHERE api = ? ORDER BY at", api)

    def reviews(self):
        return {r["finding"]: {"status": r["status"], "comment": r["comment"], "reviewed_at": r["at"]} for r in self._all("SELECT * FROM reviews")}

    def review(self, finding, status, comment):
        self._do(("INSERT INTO reviews VALUES (?, ?, ?, ?) ON CONFLICT (finding) DO UPDATE SET status = excluded.status, comment = excluded.comment, at = excluded.at",
                  (finding, status, comment, now())))


def open_store(run):
    return Store(os.environ.get("PRAMAAN_DB") or Path(run) / "inventory.db")
