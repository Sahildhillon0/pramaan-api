import threading
from pathlib import Path

from eval.files import read_jsonl
from learner import findings

MAX_ROWS = 500


class Live:
    def __init__(self, path, store):
        self.path, self.store = Path(path), store
        self.lock, self.stamp, self.rows = threading.Lock(), None, []

    def decisions(self):
        with self.lock:
            if not self.path.exists():
                return []
            info = self.path.stat()
            if self.stamp != (info.st_mtime_ns, info.st_size):
                try:
                    self.rows = read_jsonl(self.path)
                    self.stamp = (info.st_mtime_ns, info.st_size)
                except ValueError:
                    pass  # half a line is on disk, use the last good copy
            return self.rows

    def findings(self):
        rows = self.decisions()
        return {"findings": findings.build(rows, self.store.inventory(), self.store.reviews()), "decisions": len(rows)}

    def search(self, query):
        wanted = {k: v for k, v in query.items() if k in ("identity", "action", "route", "request_id")}
        found = [d for d in self.decisions() if all(d.get(k) == v for k, v in wanted.items())]
        limit = query.get("limit", "100")
        return found[-min(int(limit) if limit.isdecimal() and int(limit) else 100, MAX_ROWS):]
