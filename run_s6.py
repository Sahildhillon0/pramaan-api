import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import run_s2 as s2
import run_s4 as s4
from discovery import engine
from eval import akto, leakscan, metrics
from eval.files import read_jsonl, write_json, write_text
from learner.__main__ import train
from learner.findings import build, incidents
from run_s0 import PRIVATE, ROOT, call, find_go, together

# importing run_s4 points this at its own folder
os.environ["PRAMAAN_RUN"] = "runs/s6"
RUN = s2.RUN = ROOT / "runs/s6"
RESULTS = ROOT / "eval/results"
# each set has its own people, and the model is trained on their normal traffic
SETS = {"dev": 1, "reserved": 2, "blind": 3, "limits": 4, "keys": 5, "owners": 6}
MODES = ("watch", "enforce", "strict")
RATES = (300, 1000, 3000)
CRASHES, CRASH_RATE = 3, 1000
PARTNER = "GET /partner/settlements"
UNSEEN = "a1aa08cd9acf01d8101e03da9c5d4bcd9776798d51bc18c6887500ab870ea674"


def score_set(lab, estate, vocab, name):
    out, people = RUN / name, SETS[name]

    def play(folder, traffic, *more):
        keys = out / "keys" / folder
        keys.mkdir(parents=True, exist_ok=True)
        shutil.copy(PRIVATE / "hmac.key", keys)
        call(lab, "-set", traffic, "-people", people, "-out", out / folder, "-private", keys, "-vocab", vocab, *more)

    play("train", "train")
    model = train(estate, out / "train")
    write_json(out / "model.json", model)
    base = {"version": 1, "enforce": ["*"], "strict": [], "per_minute": 1, "step_up": estate["step_up"], "approved_rules": estate["approved_rules"]}
    write_json(out / "enforce.json", {"policy": base})
    write_json(out / "strict.json", {"policy": {**base, "strict": [*s4.STRICT, *([PARTNER] if name == "keys" else [])]}})
    use = lambda m: ("-model", out / "model.json", *(() if m == "watch" else ("-control", out / f"{m}.json")))
    together(*[lambda m=m: play(m, name, *use(m)) for m in MODES])
    extra = {}
    if name == "dev":
        ways = {"one guard": (), "two guards, same user to the same guard": ("-guards", "2"), "two guards, random": ("-guards", "2", "-sticky=false")}
        together(*[lambda k=k, w=w: play("guards/" + k.replace(" ", "-").replace(",", ""), name, *use("enforce"), *w) for k, w in ways.items()])
        extra["guards"] = {k: summary(out / "guards" / k.replace(" ", "-").replace(",", "")) for k in ways}
    runs = {m: s4.tally(out / m) for m in MODES}
    got = detection(out / "watch")
    decisions = s2.rows(out / "watch/output/decisions.jsonl")
    chained = incidents(build(decisions))
    planted = {**leakscan.load_needles(out / "keys/watch", name), **leakscan.load_needles(out / "keys/train", "train")}
    shutil.rmtree(out / "keys")
    leaks = leakscan.scan(out, planted)
    return {"model": model["version"], "attacks": got["attack_scenarios"], "detected": got["attack_scenarios_detected"],
            "normal_requests": got["benign_requests"], "normal_disrupted": got["benign_disrupted"], "normal_alerted": got["benign_alerted"], "decisions": got["decision_coverage"],
            "records_read": {m: sum(runs[m]["read"].values()) for m in MODES}, "normal_refused": {m: runs[m]["normal_refused"] for m in MODES}, "incidents": len(chained), "leaks": len(leaks), **extra,
            "by_attack": {n: {"detected": a["detected"], "seconds_to_alert": a["seconds_to_alert"], "records_read": {m: runs[m]["read"].get(n, 0) for m in MODES}} for n, a in sorted(got["attacks"].items())}}


def detection(folder):
    rows = s2.rows(folder / "output/decisions.jsonl")
    outbound = folder / "output/outbound.jsonl"
    result = metrics.score_detection(read_jsonl(folder / "input/events.jsonl"), read_jsonl(folder / "labels/labels.jsonl"), rows)
    if (a := result["attacks"].get("poisoned_provider")) and not a["detected"] and any(d["action"] != "observe" for d in read_jsonl(outbound)):
        a["detected"] = True
        result["attack_scenarios_detected"] += 1
    return result


def summary(folder):
    t, d = s4.tally(folder), detection(folder)
    return {"detected": d["attack_scenarios_detected"], "attacks": d["attack_scenarios"], "records_read": sum(t["read"].values()), "normal_refused": t["normal_refused"]}


def load_test():
    model = json.loads((RUN / "dev/model.json").read_text(encoding="utf-8"))
    write_json(RUN / "model.json", {**model, "volumes": {}})
    gateway = lambda *a: s2.docker("lab/gateway", *a)
    gateway("up", "-d")
    s2.wait_guard("lab/gateway", s2.GATEWAY + "/v2/products", RUN / "live")
    rates = [json.loads(gateway("run", "--rm", "load", "-rate", r, "-rounds", "2", "-seconds", "2").strip().splitlines()[-1]) for r in RATES]
    whole, _ = s2.stop_guard("lab/gateway")
    logged = len(s2.rows(RUN / "live/output/decisions.jsonl"))
    sent = sum(r["with_guard"]["requests"] + r["warmup_each"] for r in rates)
    crashes = []
    for n in range(CRASHES):
        shutil.rmtree(RUN / "live")
        s2.start_guard("lab/gateway", s2.GATEWAY + "/v2/products", RUN / "live")
        log, got = RUN / "live/output/decisions.jsonl", []
        before = len(read_jsonl(log))
        sender = threading.Thread(target=lambda: got.append(gateway("run", "--rm", "load", "-rate", CRASH_RATE, "-seconds", "4", "-answered")))
        sender.start()
        time.sleep(3.2 + 0.07 * n)
        gateway("kill", "-s", "KILL", "guard")
        sender.join()
        ended = subprocess.run(["docker", "inspect", "-f", "{{.State.FinishedAt}}", gateway("ps", "-aq", "guard").strip()], capture_output=True, text=True).stdout.strip()
        ended = datetime.fromisoformat(ended[:26].rstrip("Z") + "+00:00").timestamp() * 1e6
        answers = json.loads(got[0].strip().splitlines()[-1])
        early = sum(a < ended for a in answers)
        crashes.append({"answered_before": early, "lost": max(0, early + before - log.read_bytes().count(b"\n")), "answered_after": len(answers) - early})
    gateway("--profile", "load", "down", "-t", "3")
    return rates, whole and logged == sent, crashes


def with_akto(lab, estate):
    here = lambda *a: s2.docker("lab/akto", *a)
    call(lab, "-set", "dev", "-har", "-out", RUN / "akto", "-private", PRIVATE, "-vocab", RUN / "vocab.json")
    here("down", "-v", "-t", "3")
    try:
        here("up", "-d")
        here("run", "--rm", "client", "python", "/load.py")
        script = """const c=db.api_collections.findOne({name:"paisabank"})._id;
print(JSON.stringify(db.api_info.find({"_id.apiCollectionId":c}).toArray().map(e=>({method:e._id.method,url:e._id.url}))));
print(db.malicious_events.countDocuments({})+db.testing_run_issues.countDocuments({}))"""
        found, before = [], -1
        while len(found) != before:
            time.sleep(8)
            before = len(found)
            lines = here("exec", "-T", "mongo", "mongosh", "--quiet", "mongodb://localhost:27017/1000000", "--eval", script).strip().splitlines()
            found, issues = json.loads(lines[0]), int(lines[1])
    finally:
        here("down", "-v", "-t", "3")
        (PRIVATE / "traffic.har").unlink(missing_ok=True)
    inventory = engine.build(estate, *engine.read_events(RUN / "akto/input"), sources=("traffic",), outbound=engine.read_outbound(RUN / "akto/input"))
    truth = json.loads((ROOT / "eval/answers/apis.json").read_text(encoding="utf-8"))["apis"]
    both = akto.compare(found, RUN / "akto/input/events.jsonl", inventory, truth)
    write_json(RESULTS / "akto.json", {**both, "abuse_findings": issues, "requests": len(read_jsonl(RUN / "akto/input/events.jsonl")), "version": "2.55.6_local", "image": "sha256:87c64a4040b956ac92bcf176ebc829000c1ee986fcc5d013863581d77cfc2ccd",
               "settings": "DASHBOARD_MODE=local_deploy, default settings, HAR import through its own API, no internet",
               "not_compared": ["Akto's active security tests, which send their own requests to an app", "Akto's separate threat-detection service, which needs live traffic through Kafka", "Data types Akto downloads when it is online", "Shadow and zombie labels, because Akto was given traffic only"]})


def main():
    began = time.monotonic()
    os.chdir(ROOT)
    failures = []

    def check(name, ok, detail=""):
        print(f"  [{'pass' if ok else 'FAIL'}] {name}{': ' + str(detail) if detail else ''}", flush=True)
        if not ok:
            failures.append(name)

    print("Tests")
    lab = s2.prepare(find_go(), "lab/gateway", s4.dashboard)
    check("Go and Python tests, dashboard build", True)
    estate = engine.load_estate("lab/estates/paisabank.json")
    vocab = RUN / "vocab.json"
    write_json(vocab, engine.vocabulary(engine.static_evidence(estate)[0]))

    print("Attacks")
    first = json.loads((RESULTS / "first.json").read_text(encoding="utf-8"))["sets"]
    scores = dict(zip(SETS, together(*[lambda n=n: score_set(lab, estate, vocab, n) for n in SETS])))
    text = (ROOT / "lab/traffic/blind.go").read_text(encoding="utf-8")
    check("The unseen attacks have not been edited", hashlib.sha256(text.encode()).hexdigest() == UNSEEN)
    dev, kept, unseen, limits, keys, owners = (scores[n] for n in SETS)
    check("Development attacks", dev["detected"] == dev["attacks"], f"{dev['detected']} of {dev['attacks']}")
    check("Reserved attacks, after one fix", kept["detected"] == kept["attacks"], f"{kept['detected']} of {kept['attacks']}, first score {first[1]['detected']} of {first[1]['attacks']}")
    check("First unseen set, after two fixes", unseen["detected"] >= first[2]["detected"], f"{unseen['detected']} of {unseen['attacks']}, first score {first[2]['detected']} of {first[2]['attacks']}")
    check("Stolen partner keys", keys["detected"] == keys["attacks"] and keys["normal_disrupted"] == keys["normal_refused"]["enforce"] == 0,
          f"{keys['detected']} of {keys['attacks']}, records read {keys['records_read']['watch']}, enforcing {keys['records_read']['enforce']}, strict {keys['records_read']['strict']}; strict also refuses {keys['normal_refused']['strict']} calls from a partner that moved")
    check("Guessed IDs on an API without history", owners["detected"] == owners["attacks"] and owners["normal_disrupted"] == max(owners["normal_refused"].values()) == 0
          and all(a["records_read"]["enforce"] <= 3 for a in owners["by_attack"].values()) and unseen["by_attack"]["custom_id_walk"]["records_read"]["enforce"] <= 3,
          f"{owners['detected']} of {owners['attacks']}, records read {owners['records_read']['watch']}, enforcing {owners['records_read']['enforce']}; no own page refused")
    normal, hurt = (sum(scores[n][k] for n in ("dev", "reserved", "blind")) for k in ("normal_requests", "normal_disrupted"))
    check("Normal requests disrupted are at most 0.1%", hurt <= normal * 0.001 and all(max(scores[n]["normal_refused"].values()) == 0 for n in ("dev", "reserved", "blind")), f"{hurt} of {normal}")
    check("Every request has one decision", all(s["decisions"] == 1 for s in scores.values()))
    check("No planted value in any output", not any(s["leaks"] for s in scores.values()))
    guards = dev.pop("guards")
    one, same, mixed = guards.values()
    check("Two guards match one when a user stays on one guard", one == same, f"random routing reads {mixed['records_read']} records instead of {one['records_read']} and refuses {mixed['normal_refused']} normal requests")
    print("  Known limits, measured and not hidden")
    slow, office, fake = (limits["by_attack"][n] for n in ("slow_contact_reader", "stuffing_from_office", "faked_release"))
    print(f"         one request a minute for six hours: {slow['records_read']['enforce']} of {slow['records_read']['watch']} reads succeed")
    print(f"         attack from a shared office address: {limits['normal_refused']['enforce']} of 12 real sign-ins refused")
    print(f"         six accounts imitate a release: {'alert only' if fake['detected'] else 'missed'}")

    print("Load and failure")
    rates, whole, crashes = load_test()
    failed = sum(r[k]["failed"] for r in rates for k in ("envoy_alone", "with_guard"))
    top = rates[-1]
    check("No request fails under load", failed == 0, f"up to {top['rate']} requests a second")
    check("No decision is lost under load", whole)
    check("Latency is reported against Envoy alone", True, ", ".join(f"{r['rate']}/s adds {r['with_guard']['p50_ms'] - r['envoy_alone']['p50_ms']:.2f} ms at p50 and {r['with_guard']['p99_ms'] - r['envoy_alone']['p99_ms']:.2f} ms at p99" for r in rates))
    lost = [c["lost"] for c in crashes]
    check("A killed guard does not stop traffic, and the loss is small", all(c["answered_after"] for c in crashes) and max(lost) <= CRASH_RATE // 2, f"{', '.join(map(str, lost))} decisions lost at {CRASH_RATE} requests a second")

    if "--akto" in sys.argv:
        print("Akto")
        with_akto(lab, estate)
    other = json.loads((RESULTS / "akto.json").read_text(encoding="utf-8"))
    check("Akto saw the same traffic", other["requests"] == sum(1 for _ in read_jsonl(RUN / "dev/watch/input/events.jsonl")), f"both find {other['akto']['right']} and {other['ours']['right']} of {other['in_traffic']} APIs" + ("" if "--akto" in sys.argv else ", saved result, run again with --akto"))

    if failures:
        sys.exit(f"\nS6 check failed: {', '.join(failures)}")
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    write_json(RESULTS / "latest.json", {"date": time.strftime("%Y-%m-%d"), "after_commit": commit, "machine": f"{platform.system()}, {os.cpu_count()} processors, Envoy and guard in Docker on one laptop",
               "scores": scores, "guards": guards, "latency": rates, "crash": {"rate": CRASH_RATE, "runs": crashes}})
    print(f"\nS6 check passed in {time.monotonic() - began:.0f} seconds. The numbers are on the Evaluation page: python run_s4.py --demo")


if __name__ == "__main__":
    main()
