import threading
from collections import Counter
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
            files = [p for p in (self.path, self.path.with_name("outbound.jsonl")) if p.exists()]
            stamp = [(p.stat().st_mtime_ns, p.stat().st_size) for p in files]
            if self.stamp != stamp:
                try:
                    self.rows = [d for p in files for d in read_jsonl(p)]
                    self.stamp = stamp
                except ValueError:
                    pass  # half a line is on disk, use the last good copy
            return self.rows

    def findings(self):
        rows = self.decisions()
        found = findings.build(rows, self.store.inventory(), self.store.reviews())
        return {"findings": found, "incidents": findings.incidents(found), "decisions": len(rows)}

    def search(self, query):
        wanted = {k: v for k, v in query.items() if k in ("identity", "action", "route", "request_id")}
        found = [d for d in self.decisions() if all(d.get(k) == v for k, v in wanted.items())]
        limit = query.get("limit", "100")
        return found[-min(int(limit) if limit.isdecimal() and int(limit) else 100, MAX_ROWS):]

    def refused(self):
        return dict(Counter(d["action_id"] for d in self.decisions() if d.get("refused") and d.get("action_id")))

    # what enforcing each API would have done so far
    def preview(self):
        routes = {}
        for d in self.decisions():
            if d.get("direction") == "outbound":
                continue
            r = routes.setdefault(d["route"], {"route": d["route"], "label": d.get("label", ""), "requests": 0, "challenge": 0, "rate_limit": 0, "block": 0, "refused": 0, "people": set()})
            r["requests"] += 1
            r["refused"] += bool(d.get("refused"))
            if d["action"] in ("challenge", "rate_limit", "block"):
                r[d["action"]] += 1
                r["people"].add(d["identity"] or d["source"])
        return sorted(({**r, "people": len(r["people"])} for r in routes.values()), key=lambda r: (-r["people"], r["route"]))
