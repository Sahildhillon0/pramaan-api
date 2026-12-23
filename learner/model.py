import hashlib
import json
from collections import defaultdict
from datetime import datetime

from discovery.label import DATA_RISK
from learner import rules
from learner.names import family, field_noun, route_noun, shape

MIN_IDENTITIES = 5
SELF_AT = 0.95
SESSION_GAP = 1800
BIND_IDENTITIES, BIND_VALUES, BIND_SHARE = 3, 3, 0.8
SUSPICIOUS = 0.40


def route(e):
    return f"{e['method']} {shape(e['path'])}"


def uses(e, aliases):
    kind = lambda noun: aliases.get(noun, noun)
    for i, p in enumerate(e.get("path_params", []), 1):
        if p["class"] != "word":
            yield f"p{i}", kind(route_noun(e["path"], int(p["name"]))), p["value"]
    for p in e.get("query", []):
        if p.get("value"):
            yield f"q:{p['name']}", kind(field_noun(e["path"], p["name"])), p["value"]
    for f in e.get("request_fields", []):
        for v in f.get("values", []):
            yield f"b:{f['path']}", kind(field_noun(e["path"], f["path"])), v


def fields(e):
    for f in e.get("response_fields", []):
        for v in f.get("values", []):
            yield f["path"], v


def learn_fields(rows):
    seen = defaultdict(lambda: defaultdict(set))
    for e in rows:
        echoed = {v for _, _, v in uses(e, {})}
        for path, v in fields(e):
            if v not in echoed:
                seen[f"{route(e)} {path}"][v].add(e["identity"]["id"])
    out = {}
    for field, objects in seen.items():
        if len(set().union(*objects.values())) >= MIN_IDENTITIES:
            alone = sum(len(who) == 1 for who in objects.values()) / len(objects)
            out[field] = "self" if alone >= SELF_AT else "shared"
    return out


def learn_bindings(rows):
    earlier, total, links = defaultdict(lambda: defaultdict(set)), defaultdict(set), defaultdict(set)
    where = {}
    for e in rows:
        who = e["identity"]["id"]
        for slot, noun, v in uses(e, {}):
            total[noun].add((who, v))
            for field, source in sorted(earlier[who].get(v, ())):
                links[noun, source].add((who, v))
                where.setdefault((noun, source), (f"{route(e)} {slot}", field))
        for path, v in fields(e):
            earlier[who][v].add((f"{route(e)} {path}", field_noun(e["path"], path)))
    aliases, bindings = {}, []
    for (noun, source), pairs in sorted(links.items()):
        share = len(pairs) / len(total[noun])
        people, values = len({w for w, _ in pairs}), len({v for _, v in pairs})
        if people < BIND_IDENTITIES or values < BIND_VALUES or share < BIND_SHARE:
            continue
        used, field = where[noun, source]
        bindings.append({"parameter": used, "field": field, "type": source, "users": people, "share": round(share, 3)})
        if noun != source and noun not in aliases and source not in aliases:
            aliases[noun] = source
    return aliases, bindings


def learn_edges(rows, field_kinds, aliases, grants):
    edges = {(g["identity"], g["type"], g["object"]): ("GRANTED", 1.0, "approved by an analyst") for g in grants}
    for _ in range(2):
        for e in rows:
            who, used = e["identity"]["id"], list(uses(e, aliases))
            echoed = {v for _, _, v in used}
            scoped = [(who, t, v) for slot, t, v in used if slot[0] != "b"]
            allowed = all(edges.get(k, ("",))[0] in ("OWNS", "GRANTED") for k in scoped)
            for path, v in fields(e):
                field = f"{route(e)} {path}"
                learned, key = field_kinds.get(field), None
                if v in echoed:
                    continue
                noun = field_noun(e["path"], path)
                key = (who, aliases.get(noun, noun), v)
                if not scoped and learned == "self":
                    edges[key] = ("OWNS", 1.0, field)
                elif scoped and allowed and learned != "shared":
                    edges.setdefault(key, ("OWNS", 0.9, field))
    return edges


def learn_habits(rows, edges, aliases):
    visits, accessors, spread = defaultdict(list), defaultdict(set), defaultdict(set)
    for e in rows:
        who = e["identity"]["id"]
        for slot, t, v in uses(e, aliases):
            if slot[0] != "b" and (who, t, v) not in edges:
                visits[who, t, v].append(datetime.fromisoformat(e["time"]).timestamp())
                accessors[t, v].add(who)
                spread[who, t].add(v)
    owned = {(t, v) for (_, t, v), (kind, _, _) in edges.items() if kind == "OWNS"}
    for (who, t, v), times in visits.items():
        times.sort()
        sessions = 1 + sum(b - a > SESSION_GAP for a, b in zip(times, times[1:]))
        if sessions >= 2 and len(accessors[t, v]) == 1 and len(spread[who, t]) <= 2 and (t, v) not in owned:
            edges[who, t, v] = ("OWNS", 0.6, "repeated use by this user only")


def learn_slots(rows, edges, aliases):
    touched = defaultdict(lambda: defaultdict(set))
    for e in rows:
        for slot, t, v in uses(e, aliases):
            who = e["identity"]["id"]
            touched[f"{e['method']} {family(e['path'])} {slot}"][who].add((who, t, v) in edges)
    return {slot: {"identities": len(people), "privacy": round(sum(ok == {True} for ok in people.values()) / len(people), 3)}
            for slot, people in touched.items()}


def learn_staff(rows, edges, aliases, roles):
    opened = defaultdict(lambda: defaultdict(set))
    for e in rows:
        if e["identity"].get("role") in roles:
            for slot, t, v in uses(e, aliases):
                who = e["identity"]["id"]
                if slot[0] != "b" and edges.get((who, t, v), ("",))[0] not in ("OWNS", "GRANTED"):
                    opened[f"{e['identity']['role']} {e['method']} {family(e['path'])} {slot}"][who, e["time"][:10]].add(v)
    return {slot: max(map(len, days.values())) for slot, days in sorted(opened.items()) if len({who for who, _ in days}) >= 2}


def routes(inventory):
    return {f"{a['method']} {shape(a['path'])}": {"label": a["label"], "sensitivity": max((DATA_RISK[t] for t in a["sensitive_types"]), default=0)}
            for a in (inventory or {"apis": []})["apis"]}


def without_owner(inventory, slots, staff, outbound):
    known = {s.split(" ", 1)[1] for s in staff}
    ours = {f"{e['method']} {shape(e['path'])}" for e in outbound}
    names = {f"{a['method']} {shape(a['path'])}": [f"{a['method']} {family(a['path'])} p{n}" for n in range(1, shape(a["path"]).count("{}") + 1)]
             for a in (inventory or {"apis": []})["apis"]}
    return sorted(r for r, keys in names.items() if r not in ours and any(k not in known and slots.get(k, {"identities": 0})["identities"] < MIN_IDENTITIES for k in keys))


def build(events, inventory=None, decisions=(), grants=(), staff_roles=(), outbound=(), approved=(), private=(), moved=()):
    skip = {d["request_id"] for d in decisions if d["risk"] >= SUSPICIOUS}
    trusted = [e for e in events if e["request_id"] not in skip]
    rows = sorted((e for e in trusted if e["identity"]["verified"] and 200 <= e["status"] < 300),
                  key=lambda e: (e["time"], e["request_id"]))
    kinds = learn_fields(rows)
    aliases, bindings = learn_bindings(rows)
    edges = learn_edges(rows, kinds, aliases, grants)
    learn_habits(rows, edges, aliases)
    slots = learn_slots(rows, edges, aliases)
    for name in private:
        method, path = name.split(" ")
        for n in range(1, path.count("{") + 1):
            slot = f"{method} {family(path)} p{n}"
            old = slots.get(slot, {"identities": 0, "privacy": 0})
            # a person's word also counts for an API without history
            slots[slot] = {"identities": max(old["identities"], MIN_IDENTITIES), "privacy": max(old["privacy"], 0.95)}
    staff = learn_staff(rows, edges, aliases, staff_roles)
    model = {
        "fields": dict(sorted(kinds.items())), "slots": dict(sorted(slots.items())),
        "aliases": aliases, "bindings": bindings,
        "routes": routes(inventory),
        "staff_roles": sorted(staff_roles), "no_owner_data": without_owner(inventory, slots, staff, outbound),
        "staff": staff,
        "edges": [{"identity": w, "type": t, "object": v, "kind": k, "confidence": c, "source": s} for (w, t, v), (k, c, s) in sorted(edges.items())],
    }
    model |= rules.build(trusted, outbound, inventory, staff_roles, approved, moved)
    model["version"] = "m-" + hashlib.sha256(json.dumps(model, sort_keys=True).encode()).hexdigest()[:10]
    return model
