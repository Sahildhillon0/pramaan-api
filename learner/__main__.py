import argparse
from collections import Counter
from pathlib import Path

from discovery import engine
from discovery.store import open_store
from eval.files import read_jsonl, write_json
from learner import findings, model


def train(estate, run, reviewed=None):
    events, words = engine.read_events(Path(run) / "input")
    past = Path(run) / "output/decisions.jsonl"
    calls = Path(run) / "input/outbound.jsonl"
    allowed, moved = [], []
    if reviewed:
        old = read_jsonl(Path(reviewed) / "output/decisions.jsonl")
        found = findings.build(old, None, open_store(reviewed).reviews())
        allowed, moved = findings.grants(found), findings.moved(found)
    return model.build(events, engine.build(estate, events, words), read_jsonl(past) if past.exists() else (),
                       allowed, estate.get("staff_roles", ()), read_jsonl(calls) if calls.exists() else (),
                       estate.get("approved_rules", ()), estate.get("private_routes", ()), moved)


def main():
    parser = argparse.ArgumentParser(prog="learner", description="learn who owns what from recorded traffic")
    parser.add_argument("--estate", default="lab/estates/paisabank.json")
    parser.add_argument("--run", default="runs/s2/train", help="run folder with normal traffic")
    parser.add_argument("--reviewed", help="run folder whose findings marked as allowed become granted access")
    parser.add_argument("--out", default="runs/s2/model.json")
    args = parser.parse_args()
    learned = train(engine.load_estate(args.estate), args.run, args.reviewed)
    write_json(Path(args.out), learned)
    kinds = Counter(e["kind"] for e in learned["edges"])
    print(f"model {learned['version']}: " + ", ".join(f"{n} {k}" for k, n in kinds.items()) + f", {len(learned['bindings'])} ID links")


if __name__ == "__main__":
    main()
