import hashlib
from collections import defaultdict
from datetime import datetime

from learner.model import routes

LEVELS = ["observe", "alert", "challenge", "rate_limit", "block"]
GAP = 24 * 3600
SHOWN = 100
RELEASE_SECONDS = 1800
TITLES = {
    "object_access": "Reading other users' records", "credential_stuffing": "Trying leaked passwords", "code_guessing": "Guessing a password or code",
    "flow_flood": "Starting a step many times without finishing", "flow_abuse": "Breaking the normal order of steps", "role_abuse": "Using a staff or partner API",
    "heavy_use": "Far more calls than normal", "data_exposure": "API returned more personal data than normal",
    "unsafe_provider": "Unsafe reply from a third party", "possible_release": "Many users changed together, possibly a new release",
}


def _seconds(d):
    return datetime.fromisoformat(d["time"]).timestamp()


def _span(seconds):
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute"), (1, "second")):
        if seconds >= size:
            n = round(seconds / size)
            return f"in {n} {unit}{'s' if n > 1 else ''}"
    return "at once"


def _actor(d):
    if d.get("kind") in ("credential_stuffing", "code_guessing", "unsafe_provider"):
        return d["source"]
    return d["identity"] or d["source"]


def _releases(rows):
    by_route = defaultdict(list)
    for d in rows:
        if d["kind"] == "flow_abuse":
            by_route[d["route"]].append(d)
    ids = set()
    for hits in by_route.values():
        marked = [d for d in hits if any(s["name"] == "maybe_release" for s in d["signals"])]
        for d in hits:
            if any(abs(_seconds(d) - _seconds(m)) <= RELEASE_SECONDS for m in marked):
                ids.add(d["request_id"])
    return ids


def group(decisions):
    rows = sorted((d for d in decisions if d["action"] != "observe"), key=lambda d: (d["time"], d["request_id"]))
    release, chains = _releases(rows), defaultdict(list)
    for d in rows:
        key = ("possible_release", d["route"]) if d["request_id"] in release else (d["kind"], _actor(d))
        runs = chains[key]
        if not runs or _seconds(d) - _seconds(runs[-1][-1]) > GAP:
            runs.append([])
        runs[-1].append(d)
    return [(key[0], run) for key, runs in chains.items() for run in runs]


def _summary(kind, rows, records):
    took, n = _span(_seconds(rows[-1]) - _seconds(rows[0])), len(rows)
    read = sum(200 <= d.get("status", 0) < 300 for d in rows)
    if kind == "object_access":
        kinds = sorted({k for k, _ in records})
        noun = f"{kinds[0]} record" if len(kinds) == 1 else "record"
        return f"Asked for {len(records)} {noun}{'s' if len(records) != 1 else ''} with no sign of ownership {took}, and {read} of {n} requests succeeded."
    if kind == "possible_release":
        return f"{len({d['identity'] for d in rows})} users did the same new thing {took}. If this was a planned change, train the model again."
    top = max(rows, key=lambda d: (d["risk"], d["time"]))
    first = next(s for s in top["signals"] if s["name"] != "maybe_release")
    return f"{first['text'][0].upper()}{first['text'][1:]}. {n} request{'s' if n != 1 else ''} flagged {took}, {read} succeeded."


def describe(kind, rows, known):
    top = max(rows, key=lambda d: d["risk"])
    records = sorted({(d["object_type"], d["object"]) for d in rows if d.get("object")})
    signals = {}
    for d in rows:
        for s in d["signals"]:
            old = signals.get(s["name"])
            if not old or s["weight"] * s["strength"] >= old["weight"] * old["strength"]:
                signals[s["name"]] = s
    info = {r: known.get(r, {}) for r in sorted({d["route"] for d in rows})}
    sensitivity = max((i.get("sensitivity", 0) for i in info.values()), default=0)
    spread = min(1, max(len(records), len(rows) / 10) / 10)
    impact = 0.5 * sensitivity + 0.3 + 0.2 * spread
    blocked = next((i for i, d in enumerate(rows) if d["action"] == "block"), None)
    return {
        "id": "fnd_" + hashlib.sha256((kind + rows[0]["request_id"] + _actor(rows[0])).encode()).hexdigest()[:10],
        "kind": kind, "title": TITLES[kind], "summary": _summary(kind, rows, records), "owasp": top["owasp"],
        "identity": top["identity"] if kind != "possible_release" else "", "source": top["source"], "role": top.get("role", ""), "risk": top["risk"],
        "level": max((d["action"] for d in rows), key=LEVELS.index),
        "priority": round(top["risk"] * impact, 3),
        "impact": {"data": sensitivity, "exposure": 1.0, "spread": round(spread, 2)},
        "first_seen": rows[0]["time"], "last_seen": rows[-1]["time"], "requests": len(rows),
        "before_block": None if blocked is None else sum(200 <= d.get("status", 0) < 300 for d in rows[:blocked]),
        "routes": [{"route": r, "label": i.get("label", "")} for r, i in info.items()],
        "signals": sorted(signals.values(), key=lambda s: -s["weight"] * s["strength"]),
        "records": [list(r) for r in records], "model": top["model"], "learning": any(d.get("learning") for d in rows),
        "seen_in": _seen(rows),
        "steps": _steps(kind, rows, known),
        "timeline": [{k: d.get(k) for k in ("time", "route", "object", "risk", "action", "status")} for d in rows[:SHOWN]],
    }


def _seen(rows):
    first = {}
    for d in rows:
        if d.get("id_seen_in"):
            route, at = d["id_seen_in"].rsplit(" ", 1)[0], d.get("id_seen_at", "")
            first[route] = min(first.get(route, at), at)
    return [{"route": r, "time": t} for r, t in sorted(first.items())]


def _steps(kind, rows, known):
    steps = {}
    for d in rows:
        s = steps.setdefault(d["route"], {"time": d["time"], "until": d["time"], "kind": kind, "title": TITLES[kind], "route": d["route"],
                                          "label": known.get(d["route"], {}).get("label", ""), "owasp": d["owasp"], "requests": 0, "level": "observe"})
        s["until"], s["requests"] = d["time"], s["requests"] + 1
        s["level"] = max(s["level"], d["action"], key=LEVELS.index)
    return list(steps.values())


def build(decisions, inventory=None, reviews=None):
    known = routes(inventory)
    out = [describe(kind, rows, known) for kind, rows in group(decisions)]
    for f in out:
        f.update((reviews or {}).get(f["id"], {"status": "open", "comment": ""}))
    return sorted(out, key=lambda f: (f["status"] != "open", -f["priority"], f["id"]))


def grants(findings):
    return [{"identity": f["identity"], "type": t, "object": o}
            for f in findings if f["status"] == "allowed" and f["kind"] == "object_access" for t, o in f["records"]]


BEFORE_LOGIN = ("credential_stuffing", "code_guessing", "flow_flood")


def _linked(a, b):
    first, second = sorted((a, b), key=lambda f: f["first_seen"])
    if _seconds({"time": second["first_seen"]}) - _seconds({"time": first["last_seen"]}) > GAP:
        return False
    if a["identity"] and a["identity"] == b["identity"]:
        return True
    # one address can be a whole office, so it only links a sign-in attack to what follows
    return a["source"] == b["source"] and any(f["kind"] in BEFORE_LOGIN and not f["identity"] for f in (a, b))


def incidents(found):
    found = [f for f in found if f["kind"] not in ("possible_release", "unsafe_provider") and f["status"] in ("open", "confirmed")]
    groups = []
    for f in sorted(found, key=lambda f: (f["first_seen"], f["id"])):
        joined = [g for g in groups if any(_linked(f, o) for o in g)]
        groups = [g for g in groups if g not in joined] + [sum(joined, []) + [f]]
    out = []
    for g in groups:
        g.sort(key=lambda f: (f["first_seen"], f["id"]))
        steps = sorted((s for f in g for s in f["steps"]), key=lambda s: (s["time"], s["route"]))
        flagged = {s["route"] for s in steps}
        sources = {}
        for s in (s for f in g for s in f["seen_in"] if s["route"] not in flagged):
            sources[s["route"]] = min(sources.get(s["route"], s["time"]), s["time"])
        steps += [{"time": t, "kind": "context", "title": "Collected the IDs", "route": r, "label": "", "owasp": "", "requests": None, "level": "observe"} for r, t in sources.items()]
        steps.sort(key=lambda s: (s["time"], s["route"]))
        if len(steps) < 2:
            continue
        signals = {}
        for f in g:
            for s in f["signals"]:
                signals[s["name"]] = max(signals.get(s["name"], 0), s["weight"] * s["strength"])
        rest = 1.0
        for v in signals.values():
            rest *= 1 - v
        out.append({"id": "inc_" + hashlib.sha256("".join(f["id"] for f in g).encode()).hexdigest()[:10], "findings": [f["id"] for f in g],
                    "title": " then ".join(dict.fromkeys(f["title"].lower() for f in g)).capitalize(),
                    "risk": round(min(1 - rest, 0.999), 3), "priority": max(f["priority"] for f in g), "level": max((f["level"] for f in g), key=LEVELS.index),
                    "first_seen": g[0]["first_seen"], "last_seen": max(f["last_seen"] for f in g), "owasp": sorted({f["owasp"] for f in g}), "steps": steps})
    return sorted(out, key=lambda i: (-i["priority"], i["id"]))
