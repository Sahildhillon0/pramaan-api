import hashlib

from discovery.paths import is_param, shape, split

MERGE, SUGGEST = 0.80, 0.55
WEIGHTS = {"path": 0.40, "host": 0.20, "types": 0.15, "fields": 0.15, "link": 0.10}
ORDER = {"openapi": 0, "code": 1, "serverless": 2, "retired_openapi": 3, "traffic": 4, "apk": 5, "gateway": 6, "ingress": 6}


def evidence_id(e):
    return hashlib.sha256("|".join((e["source"], e["method"], e.get("public") or e["path"], e["location"])).encode()).hexdigest()[:12]


def api_key(method, path):
    return f"{method} {shape(path)}"


def _fields(e):
    return set(e.get("response_fields", ())) | set(e.get("request_fields", ()))


def match(evidence, api):
    if api["method"] not in (evidence["method"], "ANY") and evidence["method"] != "ANY":
        return 0.0, {}
    if evidence.get("service") and api.get("service") and evidence["service"] != api["service"]:
        return 0.0, {}
    mine, theirs = split(evidence["path"]), split(api["path"])
    if len(mine) != len(theirs):
        return 0.0, {}
    path, types, guess = [], [], False
    for a, b in zip(mine, theirs):
        if is_param(a) and is_param(b):
            path.append(1.0)
            types.append(1.0)
        elif is_param(b):
            path.append(0.5)
            types.append(0.5)
        elif a == "{word}":
            path.append(0.5)
            guess = True
        elif a == b:
            path.append(1.0)
        else:
            return 0.0, {}
    parts = {"path": sum(path) / len(path) if path else 1.0}
    if types:
        parts["types"] = sum(types) / len(types)
    if evidence.get("host") and api.get("host"):
        parts["host"] = float(evidence["host"] == api["host"])
    if evidence.get("service") and api.get("service"):
        parts["link"] = 1.0
    left, right = _fields(evidence), api["fields"]
    # same path, so different fields mean a stale spec, not another api
    if left and right and shape(evidence["path"]) != shape(api["path"]):
        parts["fields"] = len(left & right) / min(len(left), len(right))
    total = sum(WEIGHTS[k] for k in parts)
    score = round(sum(WEIGHTS[k] * v for k, v in parts.items()) / total, 3)
    return min(score, MERGE - 0.01) if guess else score, parts


def reconcile(evidence, decisions=()):
    apart = {(d["evidence_id"], d["api"]) for d in decisions if d["kind"] == "apart"}
    joined = {d["evidence_id"]: d["api"] for d in decisions if d["kind"] == "join"}
    apis, suggestions, unmatched = {}, [], []
    for e in sorted(evidence, key=lambda e: (ORDER[e["source"]], shape(e["path"]), e["method"], e["path"], e["location"])):
        e = {**e, "id": evidence_id(e)}
        silent = e["source"] == "traffic" and not e["answered"]
        ranked = []
        for key, api in apis.items():
            if silent and shape(e["path"]) != shape(api["path"]):
                continue
            score, parts = match(e, api)
            if score and (e["id"], key) not in apart:
                ranked.append((score, shape(e["path"]) == shape(api["path"]), key, parts))
        ranked.sort(key=lambda r: (-r[0], not r[1], r[2]))
        best = ranked[0] if ranked else (0.0, False, None, {})
        target = joined.get(e["id"])
        if target not in apis:
            target = best[2] if best[0] >= MERGE else None
        if target:
            api = apis[target]
            e["score"] = 1.0 if e["id"] in joined else best[0]
            api["evidence"].append(e)
            api["fields"] |= _fields(e)
            api["host"] = api["host"] or e.get("host")
            api["service"] = api["service"] or e.get("service")
            continue
        if silent:
            unmatched.append(e)
            continue
        key = api_key(e["method"], e["path"])
        if key in apis:
            key += f" #{e['id'][:6]}"
        e["score"] = 1.0
        apis[key] = {"key": key, "method": e["method"], "path": e["path"], "host": e.get("host"), "service": e.get("service"), "fields": set(_fields(e)), "evidence": [e]}
        if best[0] >= SUGGEST:
            suggestions.append({"evidence_id": e["id"], "evidence": f"{e['method']} {e['path']}", "source": e["source"],
                                "from": key, "api": best[2], "score": best[0], "parts": best[3]})
    return list(apis.values()), suggestions, unmatched
