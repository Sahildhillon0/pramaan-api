import json
from pathlib import Path

from discovery import code, openapi, traffic
from discovery.label import label, label_outbound
from discovery.paths import is_param, split
from discovery.reconcile import reconcile

SOURCES = ("openapi", "code", "traffic")


def load_estate(path):
    estate = json.loads(Path(path).read_text(encoding="utf-8"))
    missing = [p for k in ("code", "specs", "retired_specs") for p in estate.get(k, []) if not Path(p).exists()]
    if missing:
        raise FileNotFoundError(f"{estate['name']}: missing {', '.join(missing)}")
    return estate


def static_evidence(estate, sources=SOURCES):
    evidence, gaps = [], []
    if "openapi" in sources:
        for key, retired in (("specs", False), ("retired_specs", True)):
            for path in estate.get(key, []):
                evidence += openapi.scan(path, retired=retired)
    if "code" in sources:
        for root in estate.get("code", []):
            found, missed = code.scan(root)
            evidence += found
            gaps += missed
    return evidence, gaps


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


def build(estate, events=(), words=(), decisions=(), sources=SOURCES, outbound=()):
    evidence, gaps = static_evidence(estate, sources)
    if "traffic" in sources:
        evidence += traffic.scan(events, words)
    apis, suggestions, unmatched = reconcile(evidence, decisions)
    return {
        "estate": estate["name"], "apis": label(apis, estate) + label_outbound(traffic.scan(outbound)), "suggestions": suggestions, "gaps": gaps,
        "unmatched": [{"method": e["method"], "path": e["path"], "requests": e["requests"], "status": e["status"]} for e in unmatched],
    }
