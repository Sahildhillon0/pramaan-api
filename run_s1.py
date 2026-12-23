import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from discovery import engine
from eval import baseline, leakscan, metrics
from eval.files import read_jsonl, write_json, write_text
from run_s0 import ANSWERS, PRIVATE, ROOT, SPEC, call, find_go, together

TARGET = 0.90


def discover(lab, estate, out, known=engine.SOURCES, use=engine.SOURCES, seen=None):
    shutil.rmtree(out, ignore_errors=True)
    static, _ = engine.static_evidence(estate, known)
    write_json(out / "vocab.json", engine.vocabulary(static))
    call(lab, "-set", "dev", "-out", out, "-private", PRIVATE, "-vocab", out / "vocab.json")
    events, words = engine.read_events(out / "input")
    inventory = engine.build(estate, events, words, sources=use)
    write_json(out / "output/inventory.json", inventory)
    return events, inventory


def score(inventory):
    answers = json.loads(ANSWERS.read_text(encoding="utf-8"))["apis"]
    given = {(a["method"], baseline.normalise(a["path"])): a["label"] for a in inventory}
    right = sum(given.get((a["method"], baseline.normalise(a["path"]))) == a["label"] for a in answers)
    return {**metrics.score_discovery(answers, inventory), "all_labels": f"{right} of {len(answers)}"}


def row(name, s):
    cells = [f"{s[k]['correct']} of {s[k]['hidden']} | {metrics._percent(s[k]['precision'])}" for k in ("shadow", "zombie")]
    return f"| {name} | {' | '.join(cells)} | {s['all_labels']} |"


def crapi(capture, temp):
    sys.path.insert(0, str(ROOT / "lab/crapi"))
    import check
    import fetch
    import traffic
    fetch.main()
    up = check.compose("up", "-d", "--wait", "--wait-timeout", "240")
    if up.returncode or not check.wait_ready(30):
        sys.exit(f"crAPI did not start\n{up.stderr[-2000:]}")
    estate = engine.load_estate(ROOT / "lab/estates/crapi.json")
    out = ROOT / "runs/crapi"
    shutil.rmtree(out, ignore_errors=True)
    static, _ = engine.static_evidence(estate)
    write_json(out / "vocab.json", engine.vocabulary(static))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{s.getsockname()[1]}"
    proxy = subprocess.Popen([str(capture), "-listen", address, "-out", str(out / "input"), "-private", str(PRIVATE), "-vocab", str(out / "vocab.json")])
    try:
        for _ in range(50):
            try:
                socket.create_connection(address.split(":"), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        sent = traffic.replay(f"http://{address}")
    finally:
        proxy.terminate()
        proxy.wait()
    inventory = engine.build(estate, *engine.read_events(out / "input"))
    write_json(out / "output/inventory.json", inventory)
    documented = {(e["method"], baseline.normalise(e["path"])) for e in static if e["source"] == "openapi"}
    in_code = {(e["method"], baseline.normalise(e["path"])) for e in static if e["source"] == "code"}
    planted = [v for user in traffic.USERS for v in user]
    text = "".join(p.read_text(encoding="utf-8", errors="replace") for p in out.rglob("*") if p.is_file())
    wrong = [a["id"] for a in inventory["apis"] if a["label"] in ("shadow", "zombie") and (a["method"], baseline.normalise(a["path"])) in documented]
    return sent, inventory, len(documented & in_code), len(documented), wrong, [v for v in planted if v in text or leakscan.JWT.search(text)]


def main():
    began = time.monotonic()
    go = find_go()
    failures = []

    def check(name, ok, detail=""):
        print(f"  [{'pass' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}")
        if not ok:
            failures.append(name)

    os.chdir(ROOT)
    estate = engine.load_estate("lab/estates/paisabank.json")
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        ext = ".exe" if os.name == "nt" else ""
        lab, capture = temp / f"lab{ext}", temp / f"capture{ext}"
        print("Tests")
        together(
            lambda: call(go, "vet", "./..."),
            lambda: call(go, "test", "./..."),
            lambda: call(sys.executable, "-m", "unittest", "discover", "-s", "eval/tests", "-t", "."),
            lambda: call(sys.executable, "-m", "unittest", "discover", "-s", "discovery/tests", "-t", "."),
            lambda: call(go, "build", "-o", lab, "./cmd/lab"),
            lambda: call(go, "build", "-o", capture, "./cmd/capture"),
        )
        check("Go and Python tests", True)

        print("Exit gate")
        out = ROOT / "runs/s1"
        events, inventory = discover(lab, estate, out)
        again, no_code = together(
            lambda: discover(lab, estate, temp / "again")[1],
            lambda: discover(lab, estate, temp / "no_code", ("openapi",), ("openapi", "traffic"))[1],
        )
        apis = inventory["apis"]
        full = score(apis)
        for kind in ("shadow", "zombie"):
            s = full[kind]
            check(f"{kind.capitalize()} APIs", s["recall"] >= TARGET and (s["precision"] or 0) >= TARGET,
                  f"recall {metrics._percent(s['recall'])}, precision {metrics._percent(s['precision'])}")
        check("Every label has reasons and evidence", all(a["reasons"] and a["evidence"] for a in apis))
        check("Same input gives the same inventory", inventory == again)
        needles = leakscan.load_needles(PRIVATE, "dev")
        leaks = leakscan.scan(out, needles)
        check("No planted value in any output, including names in paths", not leaks, f"{len(needles)} forms searched")
        for path, line, kind in leaks[:10]:
            print(f"         {path}:{line}: {kind}")

        table = ["| Method | Shadow found | Shadow precision | Zombie found | Zombie precision | All labels right |", "|---|---|---|---|---|---|",
                 row("Simple rules (baseline)", score(baseline.discover(events, SPEC))),
                 row("PramaanAPI without source code", score(no_code["apis"])),
                 row("PramaanAPI, all S1 sources", full)]
        report = {"paisabank": full, "paisabank_without_code": score(no_code["apis"])}

        if "--crapi" in sys.argv:
            print("crAPI")
            sent, found, matched, documented, wrong, leaked = crapi(capture, temp)
            counts = Counter(a["label"] for a in found["apis"])
            check("Documented routes found in crAPI source", matched / documented >= TARGET, f"{matched} of {documented}")
            check("No documented crAPI route is called shadow or zombie", not wrong, ", ".join(wrong))
            check("No login details or tokens in crAPI output", not leaked)
            print(f"         {sent} requests, {len(found['apis'])} APIs: " + ", ".join(f"{n} {k}" for k, n in counts.most_common()))
            for a in found["apis"]:
                if a["label"] in ("shadow", "zombie"):
                    print(f"         {a['label']}: {a['method']} {a['path']} {a['sensitive_types'] or ''}")
            report["crapi"] = {"documented_routes_in_code": matched, "documented_routes": documented, "labels": dict(counts)}

    write_json(out / "report.json", report)
    write_text(out / "report.md", "# S1 discovery on PaisaBank\n\n" + "\n".join(table) + "\n")
    print("\n" + "\n".join(table))
    if failures:
        sys.exit(f"S1 check failed: {', '.join(failures)}")
    print(f"\nS1 check passed in {time.monotonic() - began:.0f} seconds. Open the inventory with: python -m discovery serve")


if __name__ == "__main__":
    main()
