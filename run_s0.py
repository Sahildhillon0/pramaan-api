import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from discovery import engine
from eval import baseline, leakscan, metrics
from eval.files import read_jsonl, write_json, write_jsonl, write_text

ROOT = Path(__file__).resolve().parent
PRIVATE = ROOT / ".lab"
SPEC = ROOT / "lab/paisabank/specs/openapi.json"
ESTATE = ROOT / "lab/estates/paisabank.json"
ANSWERS = ROOT / "eval/answers/apis.json"


def find_go():
    candidates = [shutil.which("go"), r"C:\Program Files\Go\bin\go.exe", "/usr/local/go/bin/go", "/opt/homebrew/bin/go"]
    for c in candidates:
        if c and os.path.exists(c):
            return c
    sys.exit("Go was not found. Install it from https://go.dev/dl/ and open a new terminal.")


def call(*command):
    result = subprocess.run([str(c) for c in command], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if result.returncode:
        sys.exit(f"FAILED: {' '.join(map(str, command))}\n{result.stdout}{result.stderr}")
    return result.stdout


def together(*jobs):
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        return [f.result() for f in [pool.submit(job) for job in jobs]]


def evaluate(lab, traffic_set, out):
    shutil.rmtree(out, ignore_errors=True)
    static, _ = engine.static_evidence(engine.load_estate(ESTATE))
    write_json(out / "vocab.json", engine.vocabulary(static))
    log = call(lab, "-set", traffic_set, "-out", out, "-private", PRIVATE, "-vocab", out / "vocab.json")
    events = read_jsonl(out / "input/events.jsonl")
    decisions = baseline.decide(events)
    inventory = baseline.discover(events, SPEC)
    write_jsonl(out / "output/decisions.jsonl", decisions)
    write_json(out / "output/inventory.json", inventory)
    labels = read_jsonl(out / "labels/labels.jsonl")
    answers = json.loads(ANSWERS.read_text(encoding="utf-8"))["apis"]
    report = {"detector": "simple rules (baseline)", "set": traffic_set,
              "detection": metrics.score_detection(events, labels, decisions),
              "discovery": metrics.score_discovery(answers, inventory)}
    write_json(out / "report.json", report)
    write_text(out / "report.md", metrics.to_markdown(report))
    return log.strip(), report


def fingerprint(folder):
    return {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(folder.rglob("*")) if p.is_file()}


def main():
    os.chdir(ROOT)
    parser = argparse.ArgumentParser(description="Run all S0 checks")
    parser.add_argument("--reserved", action="store_true",
                        help="also score the reserved set; keep this for the final evaluation in S6")
    args = parser.parse_args()
    go = find_go()
    began = time.monotonic()
    failures = []

    def check(name, ok, detail=""):
        print(f"  [{'pass' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}")
        if not ok:
            failures.append(name)

    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        lab = temp / ("lab.exe" if os.name == "nt" else "lab")
        print("Tests")
        together(
            lambda: call(go, "vet", "./..."),
            lambda: call(go, "test", "./..."),
            lambda: call(sys.executable, "-m", "unittest", "discover", "-s", "eval/tests", "-t", "."),
            lambda: call(go, "build", "-o", lab, "./cmd/lab"),
        )
        check("Go and Python tests", True)

        print("Exit gate")
        out = ROOT / "runs/dev"
        log, report = evaluate(lab, "dev", out)
        write_text(out / "console.log", log + "\n")
        check("Lab starts with one command", True, log.removeprefix("lab: "))

        again, broken = temp / "again", temp / "broken"
        together(
            lambda: evaluate(lab, "dev", again),
            lambda: call(lab, "-set", "dev", "-out", broken, "-private", PRIVATE, "-break-privacy"),
        )
        first = {k: v for k, v in fingerprint(out).items() if k != "console.log"}
        check("Replaying gives identical events and report", first == fingerprint(again))

        needles = leakscan.load_needles(PRIVATE, "dev")
        leaks = leakscan.scan(out, needles)
        check("No planted value in any output", not leaks, f"{len(needles)} forms searched")
        for path, line, kind in leaks[:10]:
            print(f"         {path}:{line}: {kind}")

        check("Leak test fails on a deliberate leak", bool(leakscan.scan(broken, needles)))

        reports = [report]
        if args.reserved:
            _, reserved = evaluate(lab, "reserved", ROOT / "runs/reserved")
            check("No planted value in reserved output",
                  not leakscan.scan(ROOT / "runs/reserved", leakscan.load_needles(PRIVATE, "reserved")))
            reports.append(reserved)

    for r in reports:
        print("\n" + metrics.to_markdown(r))
    print(f"Saved in {ROOT / 'runs'}")
    if failures:
        sys.exit(f"S0 check failed: {', '.join(failures)}")
    print(f"S0 check passed in {time.monotonic() - began:.0f} seconds.")


if __name__ == "__main__":
    main()
