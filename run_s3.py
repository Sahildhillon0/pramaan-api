import json
import os
import subprocess
import sys
import time
import zlib
from collections import defaultdict
from pathlib import Path

os.environ["PRAMAAN_RUN"] = "runs/s3"

import run_s2 as s2
from discovery import engine
from eval import leakscan, metrics
from eval.files import read_jsonl, write_json, write_text
from learner.__main__ import train
from learner.findings import LEVELS, build, incidents
from run_s0 import PRIVATE, ROOT, call, find_go, together

RUN = s2.RUN = ROOT / "runs/s3"
LEVEL = {name: i for i, name in enumerate(LEVELS)}
TYPES = {
    "Reading others' records": ("object_access", ["bola_sequential", "bola_harvested", "chained_takeover"], ["shared_statement", "feed_reader", "curious_customer"]),
    "Role abuse": ("role_abuse", ["bfla_admin", "data_harvest_search"], ["admin_console", "support_search"]),
    "OTP guessing": ("code_guessing", ["otp_guessing"], ["otp_mistyped"]),
    "OTP flooding": ("flow_flood", ["otp_flood"], ["otp_resend"]),
    "Coupon and checkout abuse": ("flow_abuse", ["coupon_stacking", "payment_skipped"], ["coupon_once", "payment_normal"]),
    "Credential stuffing": ("credential_stuffing", ["credential_stuffing", "stuffing_then_theft"], ["shared_office_login"]),
    "Heavy use": ("heavy_use", ["export_hammering"], ["app_refresh_burst"]),
    "Data exposure": ("data_exposure", ["hidden_parameter"], ["new_release"]),
    "Third-party replies": ("unsafe_provider", ["poisoned_provider"], ["provider_new_field"]),
}


def judged(folder):
    inside, outside = s2.rows(folder / "output/decisions.jsonl"), s2.rows(folder / "output/outbound.jsonl")
    merged = {d["request_id"]: d for d in inside}
    for d in outside:
        parent = d["request_id"].removesuffix("-out")
        if parent in merged and LEVEL[d["action"]] > LEVEL[merged[parent]["action"]]:
            merged[parent] = {**d, "request_id": parent}
    return inside, outside, list(merged.values())


def score(folder):
    _, _, merged = judged(folder)
    return metrics.score_detection(s2.rows(folder / "input/events.jsonl"), read_jsonl(folder / "labels/labels.jsonl"), merged)


def unseen(lab, estate, out):
    keep = lambda e: not e["identity"]["id"] or zlib.crc32(e["identity"]["id"].encode()) % 2
    events = [e for e in read_jsonl(RUN / "train/input/events.jsonl") if keep(e)]
    write_text(out / "train/input/events.jsonl", "".join(json.dumps(e) + "\n" for e in events))
    write_text(out / "train/input/outbound.jsonl", (RUN / "train/input/outbound.jsonl").read_text(encoding="utf-8"))
    write_json(out / "model.json", train(estate, out / "train"))
    call(lab, "-set", "dev", "-out", out / "dev", "-private", PRIVATE, "-vocab", RUN / "vocab.json", "-model", out / "model.json")
    return score(out / "dev")


def main():
    began = time.monotonic()
    os.chdir(ROOT)
    failures = []

    def check(name, ok, detail=""):
        print(f"  [{'pass' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}", flush=True)
        if not ok:
            failures.append(name)

    lab = s2.prepare(find_go(), "lab/gateway")
    print("Tests")
    check("Go and Python tests", True)
    print("Exit gate")
    estate = engine.load_estate("lab/estates/paisabank.json")
    model = s2.paisabank(lab, estate)
    s2.partner_keys()

    def live():
        s2.docker("lab/gateway", "up", "-d")
        s2.wait_guard("lab/gateway", s2.GATEWAY + "/v2/products", RUN / "live")
        call(lab, "-set", "dev", "-out", RUN / "live", "-through", s2.GATEWAY)
        return s2.stop_guard("lab/gateway")[0]

    def retrain():
        subprocess.run([sys.executable, "-m", "learner", "--run", RUN / "train", "--out", RUN / "again.json"], check=True, capture_output=True, env={**os.environ, "PYTHONHASHSEED": "7"})
        return json.loads((RUN / "again.json").read_text(encoding="utf-8")) == json.loads((RUN / "model.json").read_text(encoding="utf-8"))

    complete, repeatable, half = together(live, retrain, lambda: unseen(lab, estate, RUN / "unseen"))
    s2.docker("lab/gateway", "--profile", "load", "down", "-t", "3")

    inside, outside, merged = judged(RUN / "live")
    labels = {x["request_id"]: x for x in read_jsonl(RUN / "live/labels/labels.jsonl")}
    result = score(RUN / "live")
    by_scenario = defaultdict(list)
    for d in merged:
        by_scenario[labels[d["request_id"]]["scenario"]].append(d)
    for title, (kind, attacks, twins) in TYPES.items():
        caught = [a for a in attacks if any(d["action"] != "observe" and d.get("kind") == kind and labels[d["request_id"]]["malicious"] for d in by_scenario[a])]
        hurt = [t for t in twins if any(LEVEL[d["action"]] > LEVEL["alert"] for d in by_scenario[t])]
        check(title, caught == attacks and not hurt and all(by_scenario[t] for t in twins), f"{len(caught)} of {len(attacks)} attacks, {len(twins) - len(hurt)} of {len(twins)} normal twins left alone")

    inventory = engine.build(estate, *engine.read_events(RUN / "live/input"), outbound=engine.read_outbound(RUN / "live/input"))
    found = build(inside + outside, inventory)
    chains = incidents(found)
    owner = lambda f: {labels[d["request_id"].removesuffix("-out")]["scenario"] for d in inside if d["action"] != "observe" and d["identity"] == f["identity"] and d["source"] == f["source"] and d.get("kind") == f["kind"]}
    by_id = {f["id"]: f for f in found}
    names = [sorted(set().union(*(owner(by_id[i]) for i in c["findings"]))) for c in chains]
    for scenario, path in (("chained_takeover", ["GET /v2/community/posts", "GET /v2/profiles/{}/contact", "GET /v1/customers/{}", "GET /v1/accounts/{}"]), ("stuffing_then_theft", ["POST /v1/auth/login", "GET /v1/accounts/{}"])):
        mine = [c for c, n in zip(chains, names) if scenario in n]
        check(f"One ordered incident for {scenario}", len(mine) == 1 and [s["route"] for s in mine[0]["steps"]] == path, " > ".join(s["route"] for s in mine[0]["steps"]) if mine else "none")
    check("No incident mixes separate attacks", all(len(n) == 1 for n in names))
    release = by_scenario["new_release"]
    top = max((d["action"] for d in release), key=LEVELS.index)
    marked = [f for f in found if f["kind"] == "possible_release"]
    check("A new release never goes above alert", LEVEL[top] <= LEVEL["alert"] and len(marked) == 1, f"highest action {top}, shown as {len(marked)} finding")
    check("Outbound APIs are in the inventory", [a["path"] for a in inventory["apis"] if a["label"] == "outbound"] == ["kyc.provider.lab/kyc/v1/check/{integer}"])
    check("No normal request would be disrupted", result["benign_disrupted"] == 0, f"{result['benign_requests']} normal requests, {result['benign_alerted']} alerts")
    check("Every request has one decision", result["decision_coverage"] == 1 and complete and len(inside) == len(labels), f"{len(inside)} of {len(labels)}, plus {len(outside)} outbound")
    same = all(s2.without_time(s2.rows(RUN / "replay" / p)) == s2.without_time(s2.rows(RUN / "live" / p)) for p in ("input/events.jsonl", "input/outbound.jsonl", "output/decisions.jsonl", "output/outbound.jsonl"))
    check("Envoy gives the same events and decisions as the lab proxy", same)
    check("Training again in a new process gives the same model", repeatable)
    write_json(RUN / "contracts.json", model["contracts"])
    write_json(RUN / "live/output/findings.json", {"findings": found, "incidents": chains})
    needles = leakscan.load_needles(PRIVATE, "dev")
    leaks = leakscan.scan(RUN, needles)
    check("No planted value in any output", not leaks, f"{len(needles)} forms searched")
    for path, line, kind in leaks[:10]:
        print(f"         {path}:{line}: {kind}")

    table = ["| Attack | Detected | Highest action | Seconds to alert | Records read before block |", "|---|---|---|---|---|"]
    for n, a in result["attacks"].items():
        top = max((d["action"] for d in by_scenario[n]), key=LEVELS.index)
        table.append(f"| {n} | {'yes' if a['detected'] else 'no'} | {top} | {'-' if a['seconds_to_alert'] is None else a['seconds_to_alert']} | {a['records_read_before_block']} |")
    lost = [n for n, a in half["attacks"].items() if not a["detected"]]
    note = (f"With half the users missing from training: {half['attack_scenarios_detected']} of {half['attack_scenarios']} attacks detected"
            f"{' (missed ' + ', '.join(lost) + ')' if lost else ''}, {half['benign_disrupted']} normal requests disrupted, {half['benign_alerted']} alerts.")
    write_json(RUN / "report.json", {"detection": result, "half_trained": half, "model": model["version"], "incidents": len(chains), "findings": len(found)})
    write_text(RUN / "report.md", "# S3 flows and contracts\n\n" + "\n".join(table) + f"\n\n{note}\n")
    print("\n" + "\n".join(table) + f"\n\n{note}")
    if failures:
        sys.exit(f"\nS3 check failed: {', '.join(failures)}")
    print(f"\nS3 check passed in {time.monotonic() - began:.0f} seconds. See the findings with: python -m discovery serve --run runs/s3/live")


if __name__ == "__main__":
    main()
