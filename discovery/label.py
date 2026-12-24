from discovery.paths import family, version

LABEL_RISK = {"zombie": 1.0, "shadow": 0.8, "deprecated": 0.4, "unconfirmed": 0.3, "partner": 0.3,
              "internal": 0.3, "outbound": 0.3, "documented": 0.1}
DATA_RISK = {"aadhaar": 1.0, "card": 1.0, "pan": 0.9, "account": 0.7, "upi": 0.5, "phone": 0.5, "email": 0.4, "ifsc": 0.2}
MIN_RATIO = 0.8


def _merge_traffic(rows):
    if not rows:
        return None
    seen, hits = {}, {}
    for r in rows:
        for where, n in r["seen"].items():
            seen[where] = seen.get(where, 0) + n
        for s in r["sensitive"]:
            hits[s["where"], s["type"]] = hits.get((s["where"], s["type"]), 0) + s["matches"]
    status = {}
    for r in rows:
        for code, n in r["status"].items():
            status[code] = status.get(code, 0) + n
    return {
        "requests": sum(r["requests"] for r in rows), "callers": max(r["callers"] for r in rows),
        "answered": sum(r["answered"] for r in rows), "proved": sum(r.get("proved", r["answered"]) for r in rows), "status": status,
        "auth_ok": sorted({a for r in rows for a in r["auth_ok"]}), "kinds": sorted({k for r in rows for k in r["kinds"]}),
        "deprecated": any(r["deprecated"] for r in rows), "sunset": max(r["sunset"] for r in rows),
        "first_seen": min(r["first_seen"] for r in rows), "last_seen": max(r["last_seen"] for r in rows),
        "sensitive": [{"where": w, "type": k, "matches": n, "values": seen[w]}
                      for (w, k), n in sorted(hits.items()) if n / seen[w] >= MIN_RATIO],
    }


def _exposure(api, routes, in_use):
    if in_use:
        return "seen at the public gateway", "public"
    if any(not r["inside"] for _, r in api["exposed_by"]):
        return "routed by a public gateway", "public"
    # a service that is missing from the files proves nothing
    if not routes or not routes.services.get(api.get("service"), {}).get("locations"):
        return "unknown", "unknown"
    return "only inside the cluster", "internal"


def _owner(api, owners, services):
    for e in api["evidence"]:
        if e["source"] == "code":
            found = [o for o in owners if e["location"].startswith(o.rstrip("/") + "/")]
            if found:
                return owners[max(found, key=len)]
    return services.get(api.get("service"), {}).get("owner") or "unassigned"


def _owasp(lifecycle, findings):
    out = []
    if lifecycle in ("shadow", "zombie", "deprecated"):
        out.append("API9:2023 Improper Inventory Management")
    if any("sign-in" in f for f in findings):
        out.append("API2:2023 Broken Authentication")
    if any("internal" in f for f in findings):
        out.append("API8:2023 Security Misconfiguration")
    if any("missing from the specification" in f for f in findings):
        out.append("API3:2023 Broken Object Property Level Authorization")
    return out


def label(apis, estate, routes=None):
    by_source = {a["key"]: {e["source"] for e in a["evidence"]} for a in apis}
    families = {}
    for a in apis:
        a["exposed_by"] = routes.outward(a.get("service"), a["method"], a["path"]) if routes and a.get("service") else []
        if by_source[a["key"]] & {"openapi", "code", "serverless"}:
            families.setdefault((a["method"], family(a["path"])), []).append(a)
    out = []
    for a in apis:
        sources = by_source[a["key"]]
        traffic = _merge_traffic([e for e in a["evidence"] if e["source"] == "traffic"])
        specs = [e for e in a["evidence"] if e["source"] == "openapi"]
        in_use = bool(traffic and traffic["answered"])
        reasons, retired = [], []
        if specs:
            reasons.append(f"in the current specification ({specs[0]['location']})")
        else:
            reasons.append("not in the current specification")
            if "retired_openapi" in sources:
                retired.append("listed only in a retired specification")
            newer = [b for b in families.get((a["method"], family(a["path"])), [])
                     if version(b["path"]) > version(a["path"]) and "openapi" in by_source[b["key"]]]
            if newer and version(a["path"]):
                retired.append(f"replaced by {newer[0]['key']}")
        if traffic and traffic["sunset"] and traffic["sunset"] < traffic["last_seen"][:10]:
            retired.append(f"its own sunset date was {traffic['sunset']}")
        if in_use and not traffic["proved"]:
            reasons.append(f"requested {traffic['requests']} times, but every answer was a refusal or an error, which does not show that it exists")
        elif in_use:
            reasons.append(f"answered {traffic['answered']} of {traffic['requests']} requests from {traffic['callers']} callers")
        elif traffic:
            reasons.append("requested, but never answered")
        exposure, audience = _exposure(a, routes, in_use)
        apps = sorted({e["app"] for e in a["evidence"] if e["source"] == "apk"})
        if "code" in sources and not in_use:
            reasons.append("still in the deployed code")
        if "serverless" in sources and not in_use:
            reasons.append("still a deployed function")
        if sources & {"gateway", "ingress"}:
            reasons.append("a gateway still sends traffic to it")
        if apps:
            reasons.append(f"called by {', '.join(apps)}")
        if audience == "internal":
            reasons.append("no public route in the deployment files leads to it")
        deployed = bool(sources & {"code", "serverless", "gateway", "ingress"})

        deprecated = any(e.get("deprecated") for e in specs) or bool(traffic and traffic["deprecated"])
        if retired and (in_use or deployed):
            lifecycle = "zombie"
        elif specs:
            lifecycle = "deprecated" if deprecated else "documented"
        elif in_use and (deployed or apps or traffic["proved"]) or apps and deployed and audience != "internal":
            lifecycle = "shadow"
        else:
            lifecycle = "unconfirmed"
        if traffic and traffic["kinds"] == ["partner"]:
            audience = "partner"
        primary = lifecycle
        if lifecycle == "documented" and audience in ("partner", "internal") or lifecycle == "unconfirmed" and audience == "internal":
            primary = audience

        gates = [e for e in a["evidence"] if e["source"] == "serverless"] + [r for _, r in a["exposed_by"]]
        declared = specs[0]["auth"] if specs else next((g["auth"] for g in gates if g["auth"] not in ("unknown", "none")), "unknown")
        observed = traffic["auth_ok"] if traffic else []
        findings = []
        if specs and declared != "none" and "none" in observed:
            findings.append("the specification requires sign-in, but requests without it succeed")
        if in_use and "/internal/" in a["path"] + "/":
            findings.append("the path says internal, but it answers at the public gateway")
        if specs and declared != "none" and any(e["source"] == "serverless" and e["auth"] == "none" for e in a["evidence"]):
            findings.append("the specification requires sign-in, but the function is deployed without it")
        if specs and not deployed and estate.get("code"):
            findings.append("documented, but not found in code")

        promised = {f for e in specs for f in e.get("response_fields", ())}
        returned = {f for e in a["evidence"] if e["source"] == "traffic" for f in e.get("response_fields", ())}
        surplus = sorted(returned - promised) if promised else []
        if surplus:
            more = f" and {len(surplus) - 5} more" if len(surplus) > 5 else ""
            findings.append(f"returns fields missing from the specification: {', '.join(surplus[:5])}{more}")

        types = sorted({s["type"] for s in traffic["sensitive"]}, key=lambda t: -DATA_RISK[t]) if traffic else []
        data = max((DATA_RISK[t] for t in types), default=0.0)
        exposed = {"internal": 0.1, "unknown": 0.3}.get(audience, 1.0)
        out.append({
            "id": a["key"], "method": a["method"], "path": a["path"], "label": primary,
            "lifecycle": lifecycle, "audience": audience, "direction": "inbound",
            "reasons": reasons + retired, "confidence": {1: 0.6, 2: 0.8}.get(len(sources), 0.95),
            "owner": _owner(a, estate.get("owners", {}), routes.services if routes else {}), "service": a.get("service"),
            "exposed_by": [{"path": p, "location": r["location"], "kind": r["kind"], "inside": r["inside"]} for p, r in a["exposed_by"]],
            "promised_fields": sorted(promised), "auth": {"declared": declared, "observed": observed},
            "exposure": exposure,
            "sensitive_types": types, "sensitive": traffic["sensitive"] if traffic else [],
            "findings": findings, "owasp": _owasp(lifecycle, findings), "traffic": {k: v for k, v in traffic.items() if k != "sensitive"} if traffic else None,
            "risk": round(0.5 * LABEL_RISK[primary] + 0.35 * data + 0.15 * exposed, 2),
            "evidence": [{"id": e["id"], "source": e["source"], "path": e.get("public") or e["path"], "location": e["location"], "score": e["score"]}
                         for e in a["evidence"]],
        })
    return sorted(out, key=lambda x: (-x["risk"], x["path"], x["method"]))


def label_outbound(rows):
    out = []
    for r in sorted(rows, key=lambda r: (r["host"], r["path"], r["method"])):
        seen = _merge_traffic([r])
        types = sorted({s["type"] for s in seen["sensitive"]}, key=lambda t: -DATA_RISK[t])
        out.append({
            "id": f"{r['method']} {r['host']}{r['path']}", "method": r["method"], "path": r["host"] + r["path"], "label": "outbound",
            "lifecycle": "outbound", "audience": "unknown", "direction": "outbound",
            "reasons": [f"our service called {r['host']} {r['requests']} times"], "confidence": 0.8, "owner": "unassigned", "service": None, "exposed_by": [],
            "promised_fields": [], "auth": {"declared": "unknown", "observed": []}, "exposure": "called through the outbound gateway",
            "sensitive_types": types, "sensitive": seen["sensitive"], "findings": [], "traffic": {k: v for k, v in seen.items() if k != "sensitive"},
            "risk": round(0.5 * LABEL_RISK["outbound"] + 0.35 * max((DATA_RISK[t] for t in types), default=0.0), 2),
            "evidence": [{"id": f"traffic:{r['host']}{r['path']}", "source": "traffic", "path": r["path"], "location": r["location"], "score": 1}],
        })
    return out


# what the mobile app calls directly, outside our estate
def label_app_calls(calls):
    return [{"id": f"{c['method']} {c['host']}{c['path']}", "method": c["method"], "path": c["host"] + c["path"], "label": "outbound", "lifecycle": "outbound",
             "audience": "unknown", "direction": "outbound", "reasons": [f"{c['app']} calls {c['host']} directly"], "confidence": 0.6, "owner": "unassigned", "service": None,
             "exposed_by": [], "promised_fields": [], "auth": {"declared": "unknown", "observed": []}, "exposure": "called by the mobile app", "sensitive_types": [],
             "sensitive": [], "findings": [], "traffic": None, "risk": round(0.5 * LABEL_RISK["outbound"], 2),
             "evidence": [{"id": f"apk:{c['method']}{c['host']}{c['path']}", "source": "apk", "path": c["path"], "location": c["location"], "score": 1}]} for c in calls]
