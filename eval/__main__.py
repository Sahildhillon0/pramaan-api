import argparse
import json
from pathlib import Path

from eval import metrics


def main():
    parser = argparse.ArgumentParser(prog="eval", description="Score an inventory against a list of known APIs.")
    parser.add_argument("--answers", required=True, help="JSON file: a list of {method, path, label}, or an object with that list under apis")
    parser.add_argument("--inventory", default="runs/s1/output/inventory.json")
    args = parser.parse_args()
    answers = json.loads(Path(args.answers).read_text(encoding="utf-8"))
    answers = answers["apis"] if isinstance(answers, dict) else answers
    inventory = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    inventory = inventory["apis"] if isinstance(inventory, dict) else inventory
    result = metrics.score_discovery(answers, [a for a in inventory if a.get("direction", "inbound") == "inbound"])
    for label, r in result.items():
        print(f"{label}: found {r['correct']} of {r['hidden']}, recall {r['recall']}, precision {r['precision']}")
        for name, rows in (("missed", r["missed"]), ("wrong", r["wrong"])):
            for row in rows:
                print(f"  {name}: {row}")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
