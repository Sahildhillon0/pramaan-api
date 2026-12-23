import argparse
import json
from collections import Counter
from pathlib import Path

from discovery import engine
from discovery.server import make_server
from discovery.store import Store
from learner.live import Live


def main():
    parser = argparse.ArgumentParser(prog="discovery")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (("vocab", "write the path words known from code and specs"),
                       ("scan", "build the inventory"), ("serve", "scan, then open the inventory page")):
        c = commands.add_parser(name, help=text)
        c.add_argument("--estate", default="lab/estates/paisabank.json")
        c.add_argument("--run", default="runs/s1", help="run folder")
        if name == "serve":
            c.add_argument("--port", type=int, default=8910)
    args = parser.parse_args()
    run = Path(args.run)
    estate = engine.load_estate(args.estate)
    if args.command == "vocab":
        run.mkdir(parents=True, exist_ok=True)
        words = engine.known_words(estate)
        (run / "vocab.json").write_text(json.dumps(words), encoding="utf-8")
        (run / "rewrites.json").write_text(json.dumps(engine.rewrites(estate)), encoding="utf-8")
        print(f"{len(words)} known path words")
        return

    def rebuild(decisions):
        return engine.build(estate, *engine.read_events(run / "input"), decisions, outbound=engine.read_outbound(run / "input"))

    store = Store(run / "inventory.db")
    inventory = rebuild(store.decisions())
    store.save(inventory)
    counts = Counter(a["label"] for a in inventory["apis"])
    print(f"{estate['name']}: {len(inventory['apis'])} APIs, " + ", ".join(f"{n} {k}" for k, n in counts.most_common()))
    if args.command == "serve":
        server = make_server(store, rebuild, args.port, Live(run / "output/decisions.jsonl", store))
        print(f"Open http://127.0.0.1:{args.port} (Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
