from learner.model import learn_bindings
from learner.names import shape

CALLERS = {"user": "Signed-in users", "partner": "Partners", "anonymous": "Not signed in", "service": "Services"}


def data_links(events):
    return [{"from": b["field"].rsplit(" ", 1)[0], "to": b["parameter"].rsplit(" ", 1)[0], "type": b["type"]} for b in learn_bindings(events)[1]] if events else []


def build(apis, found, estate, links=()):
    nodes, edges = {}, {}

    def node(kind, name, **more):
        key = f"{kind}:{name}"
        nodes.setdefault(key, {"id": key, "kind": kind, "name": name}).update(more)
        return key

    def edge(a, b, kind, why):
        if a != b:
            edges.setdefault((a, b, kind), {"from": a, "to": b, "kind": kind, "why": why})

    for name, s in sorted(found.services.items()):
        node("service", name, owner=s["owner"] or "unassigned", open=s["open"])
    by_route = {}
    for a in apis:
        if a["direction"] == "outbound":
            host = node("outside", a["path"].split("/")[0])
            for e in a["evidence"]:
                if e["source"] == "apk":
                    edge(node("caller", e["location"].split("!")[0]), host, "calls", e["location"])
            if a["traffic"]:
                folders = list(estate.get("services", {}))
                sender = next((l["from"] for l in found.links if l["host"] == a["path"].split("/")[0]), folders[0] if len(folders) == 1 else None)
                if sender:
                    edge(node("service", sender), host, "calls", a["evidence"][0]["location"])
            continue
        me = node("api", a["id"], label=a["label"], risk=a["risk"], method=a["method"], path=a["path"], data=a["sensitive_types"],
                  exposure=a["exposure"], public=sorted({x["path"] for x in a["exposed_by"] if not x["inside"]}))
        by_route[f"{a['method']} {shape(a['path'])}"] = me
        for k in a["traffic"]["kinds"] if a["traffic"] and a["traffic"]["answered"] else []:
            edge(node("caller", CALLERS.get(k, k)), me, "calls", "seen in traffic")
        for e in a["evidence"]:
            if e["source"] == "apk":
                edge(node("caller", e["location"].split("!")[0]), me, "calls", e["location"])
        if a["service"]:
            edge(me, node("service", a["service"]), "served by", next((e["location"] for e in a["evidence"] if e["source"] != "traffic"), "gateway"))
    for l in found.links:
        target = node("service", l["to"]) if l["to"] else node("outside", l["host"])
        edge(node("service", l["from"]), target, "calls", f"{l['via']} in {l['location']}")
    for l in links:
        if l["from"] in by_route and l["to"] in by_route:
            edge(by_route[l["from"]], by_route[l["to"]], "gives IDs to", f"{l['type']} IDs from the first are used in the second")
    return {"nodes": sorted(nodes.values(), key=lambda n: (n["kind"], -n.get("risk", 0), n["name"])), "edges": sorted(edges.values(), key=lambda e: (e["from"], e["to"], e["kind"]))}
