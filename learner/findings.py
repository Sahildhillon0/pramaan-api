import hashlib
from collections import defaultdict
from datetime import datetime

from learner.model import routes

LEVELS = ["observe", "alert", "challenge", "rate_limit", "block"]
GAP = 24 * 3600
SHOWN = 100


def _seconds(d):
    return datetime.fromisoformat(d["time"]).timestamp()


def _span(seconds):
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute"), (1, "second")):
        if seconds >= size:
            n = round(seconds / size)
            return f"in {n} {unit}{'s' if n > 1 else ''}"
    return "at once"


def group(decisions):
    chains = defaultdict(list)
    for d in sorted((d for d in decisions if d["action"] != "observe"), key=lambda d: (d["time"], d["request_id"])):
        runs = chains[d["identity"], d["owasp"]]
        if not runs or _seconds(d) - _seconds(runs[-1][-1]) > GAP:
            runs.append([])
        runs[-1].append(d)
    return [run for runs in chains.values() for run in runs]


def describe(rows, known):
    top = max(rows, key=lambda d: d["risk"])
    records = sorted({(d["object_type"], d["object"]) for d in rows})
    signals = {}
    for d in rows:
        for s in d["signals"]:
            old = signals.get(s["name"])
            if not old or s["weight"] * s["strength"] >= old["weight"] * old["strength"]:
                signals[s["name"]] = s
    info = {r: known.get(r, {}) for r in sorted({d["route"] for d in rows})}
    sensitivity = max((i.get("sensitivity", 0) for i in info.values()), default=0)
    exposure = 1.0
    spread = min(1, len(records) / 10)
    impact = 0.5 * sensitivity + 0.3 * exposure + 0.2 * spread
    read = sum(200 <= d.get("status", 0) < 300 for d in rows)
    kinds = sorted({k for k, _ in records})
    noun = f"{kinds[0]} record" if len(kinds) == 1 else "record"
    took = _span(_seconds(rows[-1]) - _seconds(rows[0]))
    text = f"Asked for {len(records)} {noun}{'s' if len(records) != 1 else ''} with no sign of ownership {took}, and {read} of {len(rows)} requests succeeded."
    blocked = next((i for i, d in enumerate(rows) if d["action"] == "block"), None)
    return {
        "id": "fnd_" + hashlib.sha256((rows[0]["identity"] + rows[0]["request_id"]).encode()).hexdigest()[:10],
        "title": "Reading other users' records", "summary": text, "owasp": top["owasp"],
        "identity": top["identity"], "role": top.get("role", ""), "risk": top["risk"],
        "level": max((d["action"] for d in rows), key=LEVELS.index),
        "priority": round(top["risk"] * impact, 3),
        "impact": {"data": sensitivity, "exposure": exposure, "spread": round(spread, 2)},
        "first_seen": rows[0]["time"], "last_seen": rows[-1]["time"], "requests": len(rows),
        "before_block": None if blocked is None else sum(200 <= d.get("status", 0) < 300 for d in rows[:blocked]),
        "routes": [{"route": r, "label": i.get("label", "")} for r, i in info.items()],
        "signals": sorted(signals.values(), key=lambda s: -s["weight"] * s["strength"]),
        "records": [list(r) for r in records], "model": top["model"], "learning": any(d.get("learning") for d in rows),
        "timeline": [{k: d.get(k) for k in ("time", "route", "object", "risk", "action", "status")} for d in rows[:SHOWN]],
    }


def build(decisions, inventory=None, reviews=None):
    known = routes(inventory)
    out = [describe(rows, known) for rows in group(decisions)]
    for f in out:
        f.update((reviews or {}).get(f["id"], {"status": "open", "comment": ""}))
    return sorted(out, key=lambda f: (f["status"] != "open", -f["priority"], f["id"]))


def grants(findings):
    return [{"identity": f["identity"], "type": t, "object": o} for f in findings if f["status"] == "allowed" for t, o in f["records"]]
