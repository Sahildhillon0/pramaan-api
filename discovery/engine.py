import json
from pathlib import Path

from discovery import apk, code, config, graph, openapi, traffic
from discovery.label import label, label_app_calls, label_outbound
from discovery.paths import is_param, split
from discovery.reconcile import reconcile
from discovery.routes import Routes

SOURCES = ("openapi", "code", "traffic", "gateway", "serverless", "apk")


def load_estate(path):
    estate = json.loads(Path(path).read_text(encoding="utf-8"))
    missing = [p for k in ("code", "specs", "retired_specs", "configs", "apks") for p in estate.get(k, []) if not Path(p).exists()]
    if missing:
        raise FileNotFoundError(f"{estate['name']}: missing {', '.join(missing)}")
    return estate


def _service_of(location, services):
    near = [name for name, folder in services.items() if location.startswith(folder.rstrip("/") + "/")]
    return max(near, key=lambda n: len(services[n])) if near else None


# public paths become the paths the service sees, so both sides can be compared
def _place(e, routes, folders):
    if e["source"] == "code":
        return {**e, "service": _service_of(e["location"], folders)}
    if e["source"] == "serverless":
        return e
    found, inner = routes.inward(e["method"], e["path"], e.get("host"))
    if not found:
        return e
    moved = {"path": inner, "public": e["path"]} if inner != e["path"] else {}
    # everything goes to a catch-all route, so it says nothing about the service
    return {**e, **moved, "service": found["service"] or None if split(found["path"]) or len(routes.targets) < 2 else None}


def static_evidence(estate, sources=SOURCES):
    evidence, gaps = [], []
    if "openapi" in sources:
        for key, retired in (("specs", False), ("retired_specs", True)):
            for path in estate.get(key, []):
                try:
                    evidence += openapi.scan(path, retired=retired)
                except (openapi.SpecError, AttributeError, TypeError, KeyError, IndexError, ValueError) as e:
                    gaps.append(f"{path}: specification could not be read ({type(e).__name__})")
    if "code" in sources:
        for root in estate.get("code", []):
            found, missed = code.scan(root)
            evidence += found
            gaps += missed
            named = code.handlers(root) if any("." in e.get("operation", "") for e in evidence) else {}
            for e in [e for e in evidence if e["source"] == "openapi" and e["operation"] in named]:
                path, line = named[e["operation"]]
                evidence.append({"source": "code", "method": e["method"], "path": e["path"], "location": f"{path.as_posix()}:{line}"})
    evidence += _deployment(estate, sources)[1]
    return evidence, gaps


def _deployment(estate, sources):
    found = config.scan(estate.get("configs", [])) if {"gateway", "serverless"} & set(sources) else config.Estate()
    routes = Routes(found.routes if "gateway" in sources else [], found.services)
    routes.targets = {r["service"] for r in routes.all if r["service"]}
    evidence = found.functions if "serverless" in sources else []
    evidence = evidence + [{"source": "ingress" if r["kind"] == "ingress" else "gateway", "method": m, "path": r["path"], "location": r["location"], "service": r["service"] or None}
                           for r in routes.all if r["match"] == "exact" and r["kind"] != "serverless" for m in r["methods"] or ["ANY"]]
    calls, gaps = [], list(found.gaps)
    if "apk" in sources:
        hosts = set(estate.get("hosts", [])) | {r["host"] for r in routes.all if r["host"] != "*" and r["kind"] != "service"}
        for path in estate.get("apks", []):
            try:
                mine, outside, missed = apk.scan(path, hosts)
            except apk.ApkError as e:
                mine, outside, missed = [], [], [str(e)]
            evidence, calls, gaps = evidence + mine, calls + outside, gaps + missed
    return routes, evidence, calls, gaps, found


# paths the guard must rename the way the gateway does
def rewrites(estate):
    routes = _deployment(estate, ("gateway",))[0]
    return [{"prefix": r["path"], "to": r["rewrite"]} for r in routes.all if r["rewrite"] is not None and r["match"] == "prefix"]


def known_words(estate, sources=SOURCES):
    routes = _deployment(estate, sources)[0].all
    return vocabulary(static_evidence(estate, sources)[0] + [{"path": r["path"]} for r in routes])


def vocabulary(evidence):
    return sorted({s for e in evidence for s in split(e["path"]) if not is_param(s)})


def read_events(folder):
    def rows(name):
        path = Path(folder, name)
        return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x] if path.exists() else []
    return rows("events.jsonl"), rows("words.jsonl")


def read_outbound(folder):
    path = Path(folder, "outbound.jsonl")
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x] if path.exists() else []


def _unknown(routes, apis):
    known = {(r["location"], r["path"]) for a in apis for _, r in a["exposed_by"]}
    busy = {a["service"] for a in apis if a.get("service")}
    left = {}
    for r in routes.all:
        if (r["location"], r["path"]) not in known and r["service"] not in busy and not r["inside"]:
            left.setdefault((r["service"], r["path"]), f"{r['location']}: {r['path']} is open to {r['service'] or 'an unknown service'}, but no API behind it is known")
    return list(left.values())


def build(estate, events=(), words=(), decisions=(), sources=SOURCES, outbound=()):
    routes, deployed, calls, notes, found = _deployment(estate, sources)
    static, gaps = static_evidence(estate, [s for s in sources if s in ("openapi", "code")])
    evidence = static + deployed
    if "traffic" in sources:
        evidence += traffic.scan(events, words)
    folders = estate.get("services", {})
    apis, suggestions, unmatched = reconcile([_place(e, routes, folders) for e in evidence], decisions)
    if folders and len(folders) == 1:
        only = next(iter(folders))
        for a in apis:
            a["service"] = a["service"] or only
    seen = traffic.scan(outbound)
    out = label(apis, estate, routes) + label_outbound(seen) + label_app_calls(calls)
    return {
        "estate": estate["name"], "apis": out, "suggestions": suggestions, "gaps": gaps + notes + _unknown(routes, apis),
        "unmatched": [{"method": e["method"], "path": e["path"], "requests": e["requests"], "status": e["status"]} for e in unmatched],
        "graph": graph.build(out, found, estate, graph.data_links(events) if "traffic" in sources else []),
    }
