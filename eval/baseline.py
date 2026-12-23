# dumb rules to beat, not pramaan
import json
import re
from collections import defaultdict, deque
from datetime import datetime

WINDOW_SECONDS = 60
MAX_REQUESTS = 20
FAILED_LOGIN_WINDOW = 600
MAX_FAILED_LOGINS = 5


def normalise(path):
    return re.sub(r"\{[^}]*\}", "{}", path)


def _count(queue, now, window):
    queue.append(now)
    while now - queue[0] > window:
        queue.popleft()
    return len(queue)


def decide(events):
    requests, failures = defaultdict(deque), defaultdict(deque)
    decisions = []
    for e in events:
        now = datetime.fromisoformat(e["time"]).timestamp()
        action, reason = "observe", ""
        caller = e["identity"]["id"] or e["source"]
        if _count(requests[caller], now, WINDOW_SECONDS) > MAX_REQUESTS:
            action, reason = "rate_limit", "too many requests"
        if e["path"].endswith("/auth/login") and e["status"] == 401:
            names = [v for f in e.get("request_fields", []) if f["path"] == "username" for v in f.get("values", [])]
            if names and _count(failures[names[0]], now, FAILED_LOGIN_WINDOW) >= MAX_FAILED_LOGINS:
                action, reason = "block", "repeated failed logins"
        decisions.append({"request_id": e["request_id"], "action": action, "reason": reason})
    return decisions


def discover(events, spec_path):
    with open(spec_path, encoding="utf-8") as f:
        spec = json.load(f)
    known = {(m.upper(), normalise(p)) for p, methods in spec["paths"].items() for m in methods}
    seen = {(e["method"], normalise(e["path"])) for e in events if e["status"] != 404}
    return [{"method": m, "path": p, "label": "documented" if (m, p) in known else "shadow"} for m, p in sorted(seen)]
