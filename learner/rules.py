import re
from collections import Counter, defaultdict
from datetime import datetime
from statistics import median

from learner.names import family, shape

MIN_PEOPLE, MIN_OBJECTS, MIN_EVENTS = 5, 20, 20
ALWAYS, USUALLY = 0.98, 0.90
FOLLOW_SECONDS = 600
WINDOWS = {"300": 300, "3600": 3600, "86400": 86400, "604800": 604800}
WRITES = ("POST", "PUT", "PATCH", "DELETE")
SECRET = re.compile(r"password|passwd|pin|otp|code|token|secret|cvv|key", re.I)
STAFF_SHARE = 0.05
MIN_KEY, MIN_PLACE = 10, 3


def route(e):
    return f"{e['method']} {shape(e['path'])}"


def actor(e):
    return e["identity"]["id"] or e["source"]


def when(e):
    return datetime.fromisoformat(e["time"]).timestamp()


def ok(e):
    return 200 <= e["status"] < 300


def values(e):
    out = {(f"p{i}", p["value"]) for i, p in enumerate(e.get("path_params", []), 1) if p["class"] != "word"}
    out |= {(f"q:{p['name']}", p["value"]) for p in e.get("query", []) if p.get("value")}
    return out | {(f"b:{f['path']}", v) for f in e.get("request_fields", []) for v in f.get("values", [])}


def lifecycles(rows, approved=()):
    made, steps, users = {}, defaultdict(lambda: defaultdict(list)), defaultdict(set)
    seen = set()
    for e in rows:
        if not ok(e) or e["method"] not in WRITES:
            continue
        used = {v for _, v in values(e)}
        for v in used:
            if v in made:
                steps[v][route(e)].append(when(e))
                users[made[v], route(e)].add(actor(e))
        for f in e.get("response_fields", []):
            for v in f.get("values", []):
                if v not in used and v not in seen and v not in made:
                    made[v] = f"{route(e)} {f['path']}"
        seen |= used
    out = {}
    for source in sorted(set(made.values())):
        objects = [steps[v] for v, s in made.items() if s == source]
        names = sorted({r for o in objects for r in o})
        rules = {}
        for step in names:
            hit = [o for o in objects if step in o]
            if len(hit) < MIN_OBJECTS or len(users[source, step]) < MIN_PEOPLE:
                continue
            after = [b for b in names if b != step and sum(b in o and o[b][0] <= o[step][0] for o in hit) / len(hit) >= ALWAYS]
            once = sum(len(o[step]) == 1 for o in hit) / len(hit) >= ALWAYS
            if after or once:
                rules[step] = {"after": after, "once": once, "objects": len(hit), "people": len(users[source, step]),
                               "approved": step in approved}
        if rules:
            out[source] = rules
    return out


def follow_ups(rows):
    rows = [e for e in rows if ok(e) and e["method"] in WRITES]
    later = defaultdict(list)
    for e in rows:
        for slot, v in values(e):
            later[v].append((when(e), route(e), slot))
    seen, matched = defaultdict(list), Counter()
    for e in rows:
        for slot, v in values(e):
            key = (route(e), slot)
            seen[key].append((actor(e), v))
            for step in {(r, s) for t, r, s in later[v] if r != key[0] and 0 <= t - when(e) <= FOLLOW_SECONDS}:
                matched[key, step] += 1
    out = {}
    for (key, step), n in sorted(matched.items()):
        pairs = seen[key]
        if len(pairs) >= MIN_EVENTS and len({a for a, _ in pairs}) >= MIN_PEOPLE and len({v for _, v in pairs}) >= MIN_EVENTS and n / len(pairs) >= USUALLY:
            best = out.get(key[0])
            if not best or n / len(pairs) > best["share"]:
                out[key[0]] = {"slot": key[1], "then": step[0], "then_slot": step[1], "share": round(n / len(pairs), 3)}
    return out


def _bounds(counts):
    mid = median(counts)
    return {"median": mid, "mad": median(abs(c - mid) for c in counts), "max": max(counts)}


def volumes(rows):
    counts = {w: defaultdict(Counter) for w in WINDOWS}
    for e in rows:
        for w, size in WINDOWS.items():
            counts[w][route(e)][actor(e), int(when(e) // size)] += 1
    return {r: {w: _bounds(counts[w][r].values()) for w in WINDOWS} for r in sorted(counts["300"])}


def secrets(rows):
    fails, worst = Counter(), Counter()
    for e in rows:
        if not any(SECRET.search(f["path"].rsplit(".", 1)[-1]) for f in e.get("request_fields", [])):
            continue
        name = f"{e['method']} {family(e['path'])}"
        worst.setdefault(name, 0)
        for slot, v in values(e):
            fails[name, slot, v] = 0 if ok(e) else fails[name, slot, v] + 1
            worst[name] = max(worst[name], fails[name, slot, v])
    return dict(sorted(worst.items()))


# the busiest normal hour of a step, over all users together
def crowds(rows, follows):
    failed, open_ = defaultdict(lambda: defaultdict(set)), defaultdict(lambda: defaultdict(set))
    out = {}
    for e in rows:
        hour = int(when(e) // 3600)
        if any(SECRET.search(f["path"].rsplit(".", 1)[-1]) for f in e.get("request_fields", [])):
            name = f"tries {e['method']} {family(e['path'])}"
            out.setdefault(name, 0)
            for slot, v in values(e):
                if slot[0] == "b":
                    (failed[name][hour].discard if ok(e) else failed[name][hour].add)(v)
        for start, f in follows.items():
            name = f"started {start}"
            out.setdefault(name, 0)
            for slot, v in values(e) if ok(e) else ():
                if route(e) == start and slot == f["slot"]:
                    open_[name][hour].add(v)
                elif route(e) == f["then"] and slot == f["then_slot"]:
                    open_[name][hour].discard(v)
                    open_[name][hour - 1].discard(v)
    for hours in (failed, open_):
        for name, sets in hours.items():
            out[name] = max(map(len, sets.values()), default=0)
    return dict(sorted(out.items()))


def keys(rows, moved=()):
    seen = defaultdict(list)
    for e in rows:
        if e["identity"].get("kind") == "partner" and e["identity"]["verified"] and ok(e):
            seen[e["identity"]["id"]].append(e)
    out = {}
    for who, calls in sorted(seen.items()):
        places = Counter(e["source"] for e in calls)
        usual = {s for s, n in places.items() if n >= MIN_PLACE}
        # a partner without fixed addresses cannot be judged by address
        if len(calls) < MIN_KEY or sum(places[s] for s in usual) / len(calls) < USUALLY:
            continue
        out[who] = {"requests": len(calls), "sources": sorted(usual | {m["source"] for m in moved if m["identity"] == who}),
                    "clients": sorted({e["client"] for e in calls if e["source"] in usual}), "routes": sorted({route(e) for e in calls if e["source"] in usual})}
    return out


def contracts(rows, inventory, staff_roles):
    population, people, fields, records, count = defaultdict(set), defaultdict(lambda: defaultdict(set)), defaultdict(set), defaultdict(Counter), Counter()
    returned = defaultdict(set)
    for e in rows:
        who = e["identity"]
        if who["verified"]:
            population[who.get("role", "")].add(who["id"])
        if not ok(e):
            continue
        r = route(e)
        count[r] += 1
        if who["verified"]:
            people[r][who.get("role", "")].add(who["id"])
        for f in e.get("response_fields", []):
            returned[r].add(f["path"])
            records[r][f["path"]] = max(records[r][f["path"]], f["count"])
    promised = {}
    for a in (inventory or {"apis": []})["apis"]:
        promised[f"{a['method']} {shape(a['path'])}"] = (set(a.get("promised_fields", ())), sorted({e["source"] for e in a["evidence"]} | {"traffic"}))
    out = {}
    trusted = set(staff_roles) | {"partner"}
    for r in sorted(count):
        # a few customers on a staff route look like abuse, not like a rule
        roles = sorted(x for x, who in people[r].items() if len(who) / len(population[x]) >= STAFF_SHARE)
        spec, sources = promised.get(r, (set(), ["traffic"]))
        surplus = sorted(returned[r] - spec) if spec else []
        n = len(set().union(*people[r].values())) if people[r] else 0
        out[r] = {"roles": roles, "privileged": bool(roles) and set(roles) <= trusted and count[r] >= 3, "requests": count[r], "people": n,
                  "fields": sorted(returned[r] | spec), "records": {k: v for k, v in sorted(records[r].items()) if "[]" in k},
                  "state": "active" if count[r] >= MIN_EVENTS and n >= MIN_PEOPLE else "learning",
                  "sources": sources, "conflicts": [f"traffic returns {f}, the specification does not" for f in surplus],
                  "confidence": round(count[r] / (count[r] + 20), 2)}
    return out


def providers(rows):
    out = {}
    for e in rows:
        p = out.setdefault(f"{e['host']} {route(e)}", {"requests": 0, "fields": defaultdict(set), "bytes": 0, "content": set(), "status": set()})
        p["requests"] += 1
        p["bytes"] = max(p["bytes"], e["response_bytes"])
        p["content"].add(e.get("content", ""))
        p["status"].add(e["status"])
        for f in e.get("response_fields", []):
            p["fields"][f["path"]].add(f["class"])
    return {k: {"requests": p["requests"], "bytes": p["bytes"], "content": sorted(p["content"]), "status": sorted(p["status"]),
                "fields": {f: sorted(c) for f, c in sorted(p["fields"].items())}} for k, p in sorted(out.items())}


def build(events, outbound=(), inventory=None, staff_roles=(), approved=(), moved=()):
    rows = sorted(events, key=lambda e: (e["time"], e["request_id"]))
    follows = follow_ups(rows)
    return {"flows": lifecycles(rows, approved), "follow_ups": follows, "crowds": crowds(rows, follows), "volumes": volumes(rows), "secret_failures": secrets(rows),
            "contracts": contracts(rows, inventory, staff_roles), "providers": providers(outbound), "keys": keys(rows, moved)}
