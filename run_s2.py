import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from discovery import engine
from eval import leakscan, metrics
from eval.files import read_jsonl, write_json, write_text
from learner.__main__ import train
from learner.findings import LEVELS, build
from run_s0 import PRIVATE, ROOT, call, find_go, together

RUN, CRAPI, BIN = ROOT / "runs/s2", ROOT / "runs/s2-crapi", ROOT / "runs/bin"
GATEWAY = "http://127.0.0.1:8920"
PROBE = "00000000-0000-4000-8000-000000000001"
BOLA = ("bola_fast", "bola_sequential", "bola_statements", "bola_harvested", "bola_after_poisoning")
LEVEL = {name: i for i, name in enumerate(LEVELS)}


def docker(folder, *args, ok=True):
    r = subprocess.run(["docker", "compose", *map(str, args)], cwd=ROOT / folder, capture_output=True, text=True, encoding="utf-8")
    if ok and r.returncode:
        sys.exit(f"FAILED: docker compose {' '.join(map(str, args))}\n{r.stdout[-1500:]}{r.stderr[-1500:]}")
    return r.stdout


def wait_guard(folder, url, live, seconds=40):
    # envoy fails open, so only a logged probe proves the guard sees traffic
    end, log = time.monotonic() + seconds, live / "output/decisions.jsonl"
    while time.monotonic() < end:
        try:
            urllib.request.urlopen(urllib.request.Request(url, headers={"X-Request-Id": PROBE}), timeout=2).close()
        except OSError:
            pass
        time.sleep(0.4)
        if log.exists() and f'"request_id":"{PROBE}"' in log.read_text(encoding="utf-8") and '"status":200' in log.read_text(encoding="utf-8"):
            return
    sys.exit(f"the guard saw no traffic\n{docker(folder, 'logs', 'guard')[-1500:]}")


def rows(path):
    return [r for r in read_jsonl(path) if r["request_id"] != PROBE]


def stop_guard(folder):
    docker(folder, "stop", "-t", "10", "guard")
    line = docker(folder, "logs", "--no-log-prefix", "guard").strip().splitlines()[-1]
    return line.endswith("lost 0"), line.removeprefix("guard: ")


def start_guard(folder, url, live):
    docker(folder, "rm", "-sf", "guard")
    docker(folder, "up", "-d", "--no-deps", "guard")
    wait_guard(folder, url, live)


def without_time(items):
    return [{k: v for k, v in r.items() if k != "guard_micros"} for r in items]


def paisabank(lab, estate):
    static, _ = engine.static_evidence(estate)
    vocab = RUN / "vocab.json"
    write_json(vocab, engine.vocabulary(static))
    call(lab, "-set", "train", "-out", RUN / "train", "-private", PRIVATE, "-vocab", vocab)
    model = train(estate, RUN / "train")
    write_json(RUN / "model.json", model)
    call(lab, "-set", "dev", "-out", RUN / "replay", "-private", PRIVATE, "-vocab", vocab, "-model", RUN / "model.json")
    return model


def crapi():
    sys.path.insert(0, str(ROOT / "lab/crapi"))
    import attack
    import check
    import traffic
    folder = "lab/crapi"
    docker(folder, "rm", "-sf", "guard")
    docker(folder, "up", "-d", "--wait", "--wait-timeout", "240")
    docker(folder, "restart", "-t", "2", "envoy")
    if not check.wait_ready(30):
        sys.exit("crAPI did not answer through Envoy")
    shutil.rmtree(CRAPI, ignore_errors=True)
    estate = engine.load_estate(ROOT / "lab/estates/crapi.json")
    write_json(CRAPI / "vocab.json", engine.vocabulary(engine.static_evidence(estate)[0]))
    write_json(CRAPI / "model.json", {"version": "empty"})
    write_json(CRAPI / "jwks.json", attack.call("GET", "/identity/api/auth/jwks.json")[1])
    users = attack.enrol() + traffic.USERS
    health = check.BASE + "/health"
    start_guard(folder, health, CRAPI / "live")
    traffic.replay(check.BASE, users)
    stop_guard(folder)
    (CRAPI / "live").rename(CRAPI / "train")
    write_json(CRAPI / "model.json", train(estate, CRAPI / "train"))
    start_guard(folder, health, CRAPI / "live")
    normal = traffic.replay(check.BASE, users)
    hits = attack.harvest(*users[0])
    complete, _ = stop_guard(folder)
    decisions = rows(CRAPI / "live/output/decisions.jsonl")
    planted = [v for user in users for v in user]
    text = "".join(p.read_text(encoding="utf-8", errors="replace") for p in CRAPI.rglob("*.json*"))
    return {"normal": normal, "hits": hits, "complete": complete, "decisions": decisions,
            "leaked": [v for v in planted if v in text] or bool(leakscan.JWT.search(text))}


def prepare(go, folder, *more):
    linux = {**os.environ, "GOOS": "linux", "CGO_ENABLED": "0"}
    if subprocess.run(["docker", "info"], capture_output=True).returncode:
        sys.exit("Docker is not running. Start Docker Desktop and try again.")
    PRIVATE.mkdir(exist_ok=True)
    signing = PRIVATE / "signing.key"
    if not signing.exists():
        signing.write_bytes(secrets.token_bytes(32))
    docker(folder, "--profile", "load", "down", "-t", "3")
    shutil.rmtree(RUN, ignore_errors=True)
    lab = BIN / ("lab.exe" if os.name == "nt" else "lab-host")

    def cross():
        r = subprocess.run([go, "build", "-ldflags=-s -w", "-o", str(BIN) + os.sep, "./cmd/lab", "./cmd/guard", "./cmd/load"], env=linux, capture_output=True, text=True)
        if r.returncode:
            sys.exit(r.stderr)

    BIN.mkdir(parents=True, exist_ok=True)
    together(lambda: call(go, "vet", "./..."), lambda: call(go, "test", "./..."), cross, lambda: call(go, "build", "-o", lab, "./cmd/lab"),
             *[lambda s=s: call(sys.executable, "-m", "unittest", "discover", "-s", f"{s}/tests", "-t", ".") for s in ("eval", "discovery", "learner", "control")], *more)
    return lab


def partner_keys():
    keys = json.loads((PRIVATE / "planted-dev.json").read_text(encoding="utf-8"))["partner_key"]
    write_json(PRIVATE / "partners.json", {k: "settlement-partner" for k in keys})


def main():
    began = time.monotonic()
    os.chdir(ROOT)
    go, failures = find_go(), []

    def check(name, ok, detail=""):
        print(f"  [{'pass' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}", flush=True)
        if not ok:
            failures.append(name)

    print("Tests")
    lab = prepare(go, "lab/gateway")
    check("Go and Python tests", True)

    print("Exit gate")
    estate = engine.load_estate("lab/estates/paisabank.json")
    model = paisabank(lab, estate)
    partner_keys()
    docker("lab/gateway", "up", "-d")
    wait_guard("lab/gateway", GATEWAY + "/v2/products", RUN / "live")
    speed = json.loads(docker("lab/gateway", "run", "--rm", "load").strip().splitlines()[-1])
    whole, line = stop_guard("lab/gateway")
    logged = len(rows(RUN / "live/output/decisions.jsonl"))
    sent = speed["with_guard"]["requests"] + speed["warmup_each"]
    (RUN / "live").rename(RUN / "load")

    def through_envoy():
        try:
            with urllib.request.urlopen(GATEWAY + "/v2/products", timeout=5) as r:
                open_when_down = r.status == 200
        except OSError:
            open_when_down = False
        docker("lab/gateway", "down", "-t", "3")
        docker("lab/gateway", "up", "-d")
        wait_guard("lab/gateway", GATEWAY + "/v2/products", RUN / "live")
        call(lab, "-set", "dev", "-out", RUN / "live", "-through", GATEWAY)
        return open_when_down, stop_guard("lab/gateway")[0]

    jobs = [through_envoy] + ([crapi] if "--crapi" in sys.argv else [])
    (open_when_down, complete), *extra = together(*jobs)
    docker("lab/gateway", "--profile", "load", "down", "-t", "3")

    events, labels, decisions = (rows(RUN / "live" / p) for p in ("input/events.jsonl", "labels/labels.jsonl", "output/decisions.jsonl"))
    result = metrics.score_detection(events, labels, decisions)
    attacks = result["attacks"]
    missed = [a for a in BOLA if not attacks[a]["detected"]]
    check("Guessed-ID and harvested-ID attacks are detected", not missed, ", ".join(missed) or f"{len(BOLA)} of {len(BOLA)} scenarios")
    bad = {k: v["disrupted"] for k, v in result["twins"].items() if v["disrupted"]}
    check("No twin would be challenged, limited or blocked", not bad and result["benign_disrupted"] == 0,
          str(bad or f"{result['benign_requests']} normal requests, {result['benign_alerted']} alerts"))
    check("Every replayed request has one decision", result["decision_coverage"] == 1 and complete and len(decisions) == len(labels), f"{len(decisions)} of {len(labels)}")
    check("Nothing was altered or blocked", all(d["applied"] == "observe" for d in decisions))
    same = [rows(RUN / p / "input/events.jsonl") for p in ("replay", "live")]
    judged = [without_time(rows(RUN / p / "output/decisions.jsonl")) for p in ("replay", "live")]
    check("Envoy gives the same events and decisions as the lab proxy", same[0] == same[1] and judged[0] == judged[1])
    check("Traffic continues when the guard is down", open_when_down)
    check("The decision log keeps up with the load test", whole and logged == sent, f"{logged} of {sent}, {line}")
    alone, guarded = speed["envoy_alone"], speed["with_guard"]
    check("Latency is reported against Envoy alone", alone["failed"] == guarded["failed"] == 0 and guarded["requests"] > 0,
          f"adds {guarded['p50_ms'] - alone['p50_ms']:.2f} ms at p50 and {guarded['p99_ms'] - alone['p99_ms']:.2f} ms at p99, {speed['rate']} requests a second")
    check("Same training data gives the same model", train(estate, RUN / "train") == model)
    needles = leakscan.load_needles(PRIVATE, "dev")
    leaks = leakscan.scan(RUN, needles)
    check("No planted value in events, model, decisions or findings", not leaks, f"{len(needles)} forms searched")
    for path, line, kind in leaks[:10]:
        print(f"         {path}:{line}: {kind}")

    inventory = engine.build(estate, *engine.read_events(RUN / "live/input"))
    findings = build(decisions, inventory)
    write_json(RUN / "live/output/findings.json", findings)
    report = {"detection": result, "latency": speed, "model": model["version"], "findings": len(findings)}
    if extra:
        c = extra[0]
        print("crAPI")
        by_id = {d["request_id"]: d for d in c["decisions"]}
        stolen = [k for k, s in c["hits"].items() if s == 200]
        flagged = [k for k in stolen if LEVEL[by_id[k]["action"]] >= LEVEL["alert"]]
        others = [d for k, d in by_id.items() if k not in c["hits"]]
        disrupted = [d for d in others if LEVEL[d["action"]] > LEVEL["alert"]]
        alerts = [d for d in others if d["action"] == "alert"]
        check("Vehicle IDs taken from the feed are detected", bool(stolen) and flagged == stolen, f"{len(flagged)} of {len(stolen)} requests, levels {', '.join(by_id[k]['action'] for k in stolen)}")
        check("No normal crAPI request would be disrupted", not disrupted, f"{len(others)} requests, {len(alerts)} alerts")
        for d in (disrupted + alerts)[:8]:
            print(f"         {d['action']} {d['risk']} {d['route']} {d.get('object_type')} {[s['name'] for s in d['signals']]}")
        check("Every crAPI request has one decision", c["complete"] and len(by_id) == len(c["decisions"]))
        check("No login details or tokens in crAPI output", not c["leaked"])
        report["crapi"] = {"attack_requests": len(stolen), "flagged": len(flagged), "normal_requests": len(others), "normal_alerts": len(alerts)}

    write_json(RUN / "report.json", report)
    table = ["| Attack | Detected | Seconds to alert | Records read before block |", "|---|---|---|---|"]
    table += [f"| {n} | {'yes' if a['detected'] else 'no'} | {'-' if a['seconds_to_alert'] is None else a['seconds_to_alert']} | {a['records_read_before_block']} |" for n, a in attacks.items()]
    speeds = ["| Path | Requests | p50 ms | p95 ms | p99 ms |", "|---|---|---|---|---|"]
    speeds += [f"| {n} | {r['requests']} | {r['p50_ms']:.2f} | {r['p95_ms']:.2f} | {r['p99_ms']:.2f} |" for n, r in (("Envoy alone", alone), ("Envoy with guard", guarded))]
    write_text(RUN / "report.md", "# S2 ownership and BOLA\n\n" + "\n".join(table + [""] + speeds) + "\n")
    print("\n" + "\n".join(table + [""] + speeds))
    if failures:
        sys.exit(f"\nS2 check failed: {', '.join(failures)}")
    print(f"\nS2 check passed in {time.monotonic() - began:.0f} seconds. See the findings with: python -m discovery serve --run runs/s2/live")


if __name__ == "__main__":
    main()
