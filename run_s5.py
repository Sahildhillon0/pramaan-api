import json
import os
import shutil
import socket
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

try:
    import yaml  # noqa: F401
except ImportError:
    sys.exit("S5 reads YAML files. Run: pip install -r requirements.txt")

from discovery import apk, engine
from eval import baseline, leakscan, metrics
from eval.files import read_jsonl, write_json, write_text
from lab import apps
from learner.__main__ import train
from run_s0 import PRIVATE, ROOT, call, find_go, together

RUN = ROOT / "runs/s5"
TARGET = 0.90
FAKE = ("FAKE-PASS-7731", "FAKE-KEY-90417", "9812345670", "FAKE-SMS-PASS-5512", "FAKE-DB-PASS-6643")
NO_CODE = tuple(s for s in engine.SOURCES if s != "code")
S1 = ("openapi", "code", "traffic")
KINDS = ("shadow", "zombie")


def discover(lab, estate, traffic_set, out, sources=engine.SOURCES, known=None):
    write_json(out / "vocab.json", engine.known_words(estate, known or sources))
    write_json(out / "rewrites.json", engine.rewrites(estate) if "gateway" in sources else [])
    call(lab, "-set", traffic_set, "-out", out, "-private", PRIVATE, "-vocab", out / "vocab.json", "-rewrites", out / "rewrites.json")
    inventory = engine.build(estate, *engine.read_events(out / "input"), sources=sources, outbound=engine.read_outbound(out / "input"))
    write_json(out / "output/inventory.json", inventory)
    return inventory


def score(name, inventory):
    answers = json.loads((ROOT / f"eval/answers/{name}.json").read_text(encoding="utf-8"))["apis"]
    apis = [a for a in inventory["apis"] if a["direction"] == "inbound"]
    given = {(a["method"], baseline.normalise(a["path"])): a["label"] for a in apis}
    wrong = [f"{a['method']} {a['path']}" for a in answers if given.get((a["method"], baseline.normalise(a["path"]))) != a["label"]]
    return {**metrics.score_discovery(answers, apis), "all_labels": f"{len(answers) - len(wrong)} of {len(answers)}", "wrong_labels": wrong}


def row(name, s):
    return f"| {name} | " + " | ".join(f"{s[k]['correct']} of {s[k]['hidden']} | {metrics._percent(s[k]['precision'])}" for k in KINDS) + f" | {s['all_labels']} |"


# the guard must know that two public paths are one API
def renamed(lab, bank, temp):
    out = temp / "guard"
    vocab = out / "vocab.json"
    write_json(vocab, engine.known_words(bank))
    write_json(out / "rewrites.json", engine.rewrites(bank))
    call(lab, "-set", "train", "-out", out / "train", "-private", PRIVATE, "-vocab", vocab)
    write_json(out / "model.json", train(bank, out / "train"))

    def one(name, *more):
        call(lab, "-set", "estate", "-out", out / name, "-private", PRIVATE, "-vocab", vocab, "-model", out / "model.json", *more)
        return metrics.score_detection(read_jsonl(out / name / "input/events.jsonl"), read_jsonl(out / name / "labels/labels.jsonl"), read_jsonl(out / name / "output/decisions.jsonl"))
    return together(lambda: one("with", "-rewrites", out / "rewrites.json"), lambda: one("without"))


def outside(name):
    apps.fetch(name)
    truth = json.loads((ROOT / "eval/answers/outside.json").read_text(encoding="utf-8"))[name]
    inventory = engine.build(engine.load_estate(f"lab/estates/{name}.json"))
    write_json(RUN / name / "output/inventory.json", inventory)
    in_code = {(a["method"], baseline.normalise(a["path"])) for a in inventory["apis"] if any(e["source"] == "code" for e in a["evidence"])}
    wanted = {(m, baseline.normalise(p)) for m, p in truth["apis"]}
    return truth, len(wanted & in_code), len(wanted), sorted(in_code - wanted), inventory


def no_network(path, hosts):
    def refuse(*args, **kwargs):
        raise AssertionError("network used")
    with mock.patch.object(socket, "socket", refuse), mock.patch.object(socket, "create_connection", refuse), mock.patch.object(socket, "getaddrinfo", refuse):
        return apk.scan(path, hosts)


def main():
    began = time.monotonic()
    os.chdir(ROOT)
    failures = []

    def check(name, ok, detail=""):
        print(f"  [{'pass' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}", flush=True)
        if not ok:
            failures.append(name)

    go = find_go()
    shutil.rmtree(RUN, ignore_errors=True)
    bank, old = engine.load_estate("lab/estates/bank.json"), engine.load_estate("lab/estates/paisabank.json")
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        lab = temp / ("lab.exe" if os.name == "nt" else "lab")
        print("Tests")
        together(lambda: call(go, "vet", "./..."), lambda: call(go, "test", "./..."), lambda: call(go, "build", "-o", lab, "./cmd/lab"),
                 *[lambda s=s: call(sys.executable, "-m", "unittest", "discover", "-s", f"{s}/tests", "-t", ".") for s in ("eval", "discovery", "learner")])
        check("Go and Python tests", True)

        # one run first, it makes the keys the others need
        inventory = discover(lab, bank, "estate", RUN)
        again, first, bare, new, guard, *others = together(
            lambda: discover(lab, bank, "estate", temp / "again"),
            lambda: discover(lab, old, "dev", temp / "s1"),
            lambda: discover(lab, bank, "estate", temp / "bare", ("openapi", "traffic")),
            lambda: discover(lab, bank, "estate", temp / "new", NO_CODE),
            lambda: renamed(lab, bank, temp),
            *[lambda n=n: outside(n) for n in ("boutique", "vampi", "juiceshop")])
        apis = inventory["apis"]

        print("Exit gate")
        sources = {e["source"] for a in apis for e in a["evidence"]}
        check("All source types feed one inventory", {"openapi", "code", "traffic", "gateway", "serverless", "apk"} <= sources, ", ".join(sorted(sources)))
        s1, full = score("apis", first), score("estate", inventory)
        for kind in KINDS:
            check(f"{kind.capitalize()} recall has not fallen since S1", s1[kind]["recall"] == 1 and s1[kind]["precision"] == 1, f"{s1[kind]['correct']} of {s1[kind]['hidden']}")
            check(f"{kind.capitalize()} APIs in the wider estate", full[kind]["recall"] >= TARGET and (full[kind]["precision"] or 0) >= TARGET,
                  f"recall {metrics._percent(full[kind]['recall'])}, precision {metrics._percent(full[kind]['precision'])}")
        check("Every label has reasons and evidence", all(a["reasons"] and a["evidence"] for a in apis))
        check("Same input gives the same inventory", inventory == again)
        found, calls, gaps = no_network(bank["apks"][0], set(bank["hosts"]))
        check("The APK reader makes no network calls", len(found) > 20, f"{len(found)} APIs, {len(calls)} outside call, {len(gaps)} path it could not finish")

        nodes = {n["id"]: n for n in inventory["graph"]["nodes"]}
        inbound = {a["id"] for a in apis if a["direction"] == "inbound"}
        check("The graph shows every API, caller, service and outside host",
              {n["name"] for n in nodes.values() if n["kind"] == "api"} == inbound and {"caller", "service", "outside"} <= {n["kind"] for n in nodes.values()}
              and all(e["from"] in nodes and e["to"] in nodes for e in inventory["graph"]["edges"]), f"{len(nodes)} boxes, {len(inventory['graph']['edges'])} lines")
        needles = leakscan.load_needles(PRIVATE, "estate")
        text = "".join(p.read_text(encoding="utf-8", errors="replace") for p in RUN.rglob("*") if p.is_file() and "labels" not in p.parts)
        leaks = leakscan.scan(RUN, needles)
        check("No planted value or secret in any output", not leaks and not [v for v in FAKE if v in text], f"{len(needles)} forms searched")

        name = "bola_renamed_path"
        known, blind = guard[0]["attacks"][name], guard[1]["attacks"][name]
        check("A renamed path does not hide an attack from the guard", known["detected"], f"{known['records_read_before_block']} records read before a block, {blind['records_read_before_block']} when renames are not known")
        check("Normal use of the renamed path is not disturbed", guard[0]["benign_disrupted"] == 0, f"{guard[0]['benign_requests']} requests")

        print("Apps we did not write, set up only by a configuration file")
        rows = []
        for truth, right, total, extra, got in others:
            check(truth["name"], right / total >= TARGET and not extra, f"{right} of {total} written routes, {truth['first_run']} on the first run" + (f", {truth['generated']} more are only made while it starts" if truth["generated"] else ""))
            rows.append(f"| {truth['name']} | {truth['first_run']} of {total} | {right} of {total} | {truth['generated']} |")

        table = ["| Sources | Shadow found | Shadow precision | Zombie found | Zombie precision | All labels right |", "|---|---|---|---|---|---|",
                 row("Specifications and traffic only", score("estate", bare)), row("Everything except source code", score("estate", new)), row("All sources", full)]
        outer = ["| App | First run | Now | Made while starting, not found |", "|---|---|---|---|", *rows]
        write_json(RUN / "report.json", {"estate": full, "without_code": score("estate", new), "specs_and_traffic": score("estate", bare), "guard": guard, "s1": s1})
        write_text(RUN / "report.md", "# S5 full coverage\n\n" + "\n".join(table) + "\n\n" + "\n".join(outer) + "\n")
    print("\n" + "\n".join(table) + "\n\n" + "\n".join(outer))
    if failures:
        sys.exit(f"S5 check failed: {', '.join(failures)}")
    print(f"\nS5 check passed in {time.monotonic() - began:.0f} seconds. Open the graph with: python -m discovery serve --estate lab/estates/bank.json --run runs/s5, then /map")


if __name__ == "__main__":
    main()
