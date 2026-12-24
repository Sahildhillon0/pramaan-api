from collections import Counter

from discovery.paths import is_param, split

NOT_FOUND = (404, 405)
# a refusal or an error does not show that the API exists
UNPROVEN = (401, 403, 404, 405, 429)


def _resolve(event, words):
    segments = event["path"].split("/")
    for p in event.get("path_params", []):
        if p["class"] == "word" and p["value"] in words:
            segments[int(p["name"])] = words[p["value"]]
    return "/".join(segments)


def _host(h):
    h = (h or "").lower()
    return h.removesuffix(":443").removesuffix(":80")


def scan(events, words=()):
    known = {w["value"]: w["word"] for w in words}
    groups = {}
    for e in events:
        path = "/" + "/".join(split(_resolve(e, known)))
        g = groups.setdefault((e["method"], path), {
            "source": "traffic", "method": e["method"], "path": path, "host": _host(e["host"]),
            "location": f"traffic at {e['host']}", "requests": 0, "callers": set(), "kinds": set(), "status": Counter(),
            "auth_ok": set(), "deprecated": False, "sunset": "", "first_seen": e["time"], "last_seen": e["time"],
            "request_fields": set(), "response_fields": set(), "seen": Counter(), "sensitive": Counter()})
        g["requests"] += 1
        g["callers"].add(e["identity"]["id"] or e["source"])
        g["kinds"].add(e["identity"]["kind"])
        g["status"][str(e["status"])] += 1
        g["first_seen"], g["last_seen"] = min(g["first_seen"], e["time"]), max(g["last_seen"], e["time"])
        g["deprecated"] |= bool(e.get("deprecated"))
        g["sunset"] = max(g["sunset"], e.get("sunset", ""))
        ok = 200 <= e["status"] < 300
        if ok:
            g["auth_ok"].add(e["auth"])
        for part, wanted in (("request_fields", True), ("response_fields", ok)):
            for f in e.get(part, []) if wanted else []:
                if f["path"]:
                    g[part].add(f["path"])
                where = f"{part.split('_')[0]} {f['path']}"
                g["seen"][where] += f["count"]
                for kind, n in f.get("sensitive", {}).items():
                    g["sensitive"][where, kind] += n
        position = [i for i, s in enumerate(e["path"].split("/")) if is_param(s)]
        named = [(f"path {{{position.index(int(p['name'])) + 1}}}", p) for p in e.get("path_params", []) if p["name"].isdigit() and int(p["name"]) in position]
        for where, p in named + [(f"query {p['name']}", p) for p in e.get("query", [])]:
            g["seen"][where] += 1
            if p.get("sensitive"):
                g["sensitive"][where, p["sensitive"]] += 1
    out = []
    for g in groups.values():
        out.append({**g, "callers": len(g["callers"]), "kinds": sorted(g["kinds"]), "auth_ok": sorted(g["auth_ok"]),
                    "status": dict(sorted(g["status"].items())),
                    "answered": sum(n for s, n in g["status"].items() if int(s) not in NOT_FOUND),
                    "proved": sum(n for s, n in g["status"].items() if int(s) not in UNPROVEN and int(s) < 500),
                    "request_fields": sorted(g["request_fields"]), "response_fields": sorted(g["response_fields"]),
                    "seen": dict(sorted(g["seen"].items())),
                    "sensitive": [{"where": w, "type": k, "matches": n, "values": g["seen"][w]}
                                  for (w, k), n in sorted(g["sensitive"].items())]})
    return out
