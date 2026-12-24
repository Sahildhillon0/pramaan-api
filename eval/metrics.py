from collections import defaultdict
from datetime import datetime

from eval.baseline import normalise

ACTIONS = ["observe", "alert", "challenge", "rate_limit", "block"]
LEVEL = {name: i for i, name in enumerate(ACTIONS)}


def _ratio(part, whole):
    return round(part / whole, 4) if whole else None


def score_detection(events, labels, decisions):
    times = {e["request_id"]: datetime.fromisoformat(e["time"]) for e in events}
    levels = {}
    for d in decisions:
        if d["request_id"] in levels:
            raise ValueError(f"duplicate decision for {d['request_id']}")
        levels[d["request_id"]] = LEVEL[d["action"]]
    if set(times) != {x["request_id"] for x in labels}:
        raise ValueError("events and labels do not cover the same requests")
    if set(levels) - set(times):
        raise ValueError("a decision refers to an unknown request")

    scenarios = defaultdict(list)
    for label in labels:
        scenarios[(label["kind"], label["scenario"])].append(label)

    attacks, twins = {}, {}
    benign = disrupted = alerted = 0
    for (kind, name), rows in sorted(scenarios.items()):
        good = [r for r in rows if not r["malicious"]]
        got = [levels.get(r["request_id"], 0) for r in good]
        benign += len(good)
        disrupted += sum(x >= LEVEL["challenge"] for x in got)
        alerted += sum(x == LEVEL["alert"] for x in got)
        if kind == "twin":
            twins[name] = {"requests": len(good), "disrupted": sum(x >= LEVEL["challenge"] for x in got)}
        if kind != "attack":
            continue
        bad = [r for r in rows if r["malicious"]]
        alert = next((i for i, r in enumerate(bad) if levels.get(r["request_id"], 0) >= LEVEL["alert"]), None)
        block = next((i for i, r in enumerate(bad) if levels.get(r["request_id"], 0) >= LEVEL["block"]), None)
        attacks[name] = {
            "malicious_requests": len(bad),
            "detected": alert is not None,
            "seconds_to_alert": None if alert is None else round(
                (times[bad[alert]["request_id"]] - times[bad[0]["request_id"]]).total_seconds(), 1),
            "records_read_before_block": sum(r["leaked"] for r in bad[:block]),
        }
    found = sum(a["detected"] for a in attacks.values())
    return {
        "attacks": attacks,
        "twins": twins,
        "attack_scenarios": len(attacks),
        "attack_scenarios_detected": found,
        "detection_recall": _ratio(found, len(attacks)),
        "benign_requests": benign,
        "benign_disrupted": disrupted,
        "benign_disruption_rate": _ratio(disrupted, benign),
        "benign_alerted": alerted,
        "decision_coverage": _ratio(len(levels), len(times)),
    }


def score_discovery(answers, inventory):
    truth = {(a["method"], normalise(a["path"])): a["label"] for a in answers}
    given = {}
    for a in inventory:
        given.setdefault((a["method"], normalise(a["path"])), set()).add(a["label"])
    result = {}
    for label in ("shadow", "zombie"):
        real = {k for k, v in truth.items() if v == label}
        claimed = {k for k, v in given.items() if label in v}
        result[label] = {
            "hidden": len(real),
            "correct": len(real & claimed),
            "recall": _ratio(len(real & claimed), len(real)),
            "precision": _ratio(len(real & claimed), len(claimed)),
            "missed": sorted(" ".join(k) for k in real - claimed),
            "wrong": sorted(" ".join(k) for k in claimed - real),
        }
    return result


def _percent(value):
    return "n/a" if value is None else f"{value:.1%}"


def to_markdown(report):
    d, inv = report["detection"], report["discovery"]
    lines = [
        f"# Evaluation: {report['detector']} on the {report['set']} set", "",
        "| Measure | Result |", "|---|---|",
        f"| Attack scenarios detected | {d['attack_scenarios_detected']} of {d['attack_scenarios']} ({_percent(d['detection_recall'])}) |",
        f"| Benign requests disrupted | {d['benign_disrupted']} of {d['benign_requests']} ({_percent(d['benign_disruption_rate'])}) |",
        f"| Requests with a decision | {_percent(d['decision_coverage'])} |",
    ]
    for label, s in inv.items():
        lines.append(f"| {label.capitalize()} APIs found and labelled | {s['correct']} of {s['hidden']} "
                     f"(recall {_percent(s['recall'])}, precision {_percent(s['precision'])}) |")
    lines += ["", "| Attack | Detected | Seconds to alert | Records read before block |", "|---|---|---|---|"]
    for name, a in d["attacks"].items():
        seconds = "-" if a["seconds_to_alert"] is None else a["seconds_to_alert"]
        lines.append(f"| {name} | {'yes' if a['detected'] else 'no'} | {seconds} | {a['records_read_before_block']} |")
    lines += ["", "| Benign twin | Requests | Disrupted |", "|---|---|---|"]
    lines += [f"| {name} | {t['requests']} | {t['disrupted']} |" for name, t in d["twins"].items()]
    return "\n".join(lines) + "\n"
