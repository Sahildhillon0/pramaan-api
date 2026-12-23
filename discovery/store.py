import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS inventory (id INTEGER PRIMARY KEY CHECK (id = 1), body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS decisions (evidence_id TEXT, api TEXT, kind TEXT, reason TEXT, at TEXT, PRIMARY KEY (evidence_id, api));
CREATE TABLE IF NOT EXISTS reviews (finding TEXT PRIMARY KEY, status TEXT NOT NULL, comment TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS history (at TEXT, api TEXT, change TEXT);
"""


def _now():
    return datetime.now(UTC).isoformat(timespec="seconds")


class Store:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._open()) as db, db:
            db.executescript(SCHEMA)

    def _open(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        return db

    def inventory(self):
        with closing(self._open()) as db:
            row = db.execute("SELECT body FROM inventory").fetchone()
        return json.loads(row["body"]) if row else None

    def save(self, inventory):
        old = {a["id"]: a["label"] for a in (self.inventory() or {"apis": []})["apis"]}
        new = {a["id"]: a["label"] for a in inventory["apis"]}
        changes = [(k, f"added as {v}") for k, v in new.items() if k not in old]
        changes += [(k, f"{old[k]} to {v}") for k, v in new.items() if k in old and old[k] != v]
        changes += [(k, "removed") for k in old if k not in new]
        with closing(self._open()) as db, db:
            db.execute("INSERT OR REPLACE INTO inventory VALUES (1, ?)", (json.dumps(inventory),))
            db.executemany("INSERT INTO history VALUES (?, ?, ?)", [(_now(), k, c) for k, c in changes])

    def decisions(self):
        with closing(self._open()) as db:
            return [dict(r) for r in db.execute("SELECT * FROM decisions ORDER BY at, evidence_id, api")]

    def decide(self, evidence_id, api, kind, reason=""):
        with closing(self._open()) as db, db:
            db.execute("DELETE FROM decisions WHERE evidence_id = ? AND (api = ? OR kind = 'join')", (evidence_id, api))
            if kind != "forget":
                db.execute("INSERT INTO decisions VALUES (?, ?, ?, ?, ?)", (evidence_id, api, kind, reason, _now()))
            db.execute("INSERT INTO history VALUES (?, ?, ?)", (_now(), api, f"{kind} {evidence_id}: {reason}"))

    def history(self, api):
        with closing(self._open()) as db:
            return [dict(r) for r in db.execute("SELECT * FROM history WHERE api = ? ORDER BY rowid", (api,))]

    def reviews(self):
        with closing(self._open()) as db:
            return {r["finding"]: {"status": r["status"], "comment": r["comment"], "reviewed_at": r["at"]} for r in db.execute("SELECT * FROM reviews")}

    def review(self, finding, status, comment):
        with closing(self._open()) as db, db:
            db.execute("INSERT OR REPLACE INTO reviews VALUES (?, ?, ?, ?)", (finding, status, comment, _now()))
