import argparse
import json
import os
import threading
import time
from pathlib import Path

import redis

from control.api import Control
from control.link import Link
from control.store import Policies
from discovery import engine
from discovery.server import make_server
from learner.live import Live


def patient(make, seconds=30):
    end = time.monotonic() + seconds
    while True:
        try:
            return make()
        except Exception:
            if time.monotonic() > end:
                raise
            time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(prog="control", description="control API and dashboard")
    parser.add_argument("--estate", default="lab/estates/paisabank.json")
    parser.add_argument("--run", required=True, help="folder the guard writes to")
    parser.add_argument("--models", required=True)
    parser.add_argument("--pages", default="dashboard/dist")
    parser.add_argument("--tokens", required=True)
    parser.add_argument("--redis", default="redis")
    parser.add_argument("--redis-password", required=True)
    parser.add_argument("--model", required=True, help="model file the guard starts with")
    parser.add_argument("--port", type=int, default=8930)
    args = parser.parse_args()
    run, estate = Path(args.run), engine.load_estate(args.estate)
    current, known = json.loads(Path(args.model).read_text(encoding="utf-8"))["version"], {p.stem for p in Path(args.models).glob("m-*.json")}
    store = patient(lambda: Policies(os.environ["PRAMAAN_DB"], {"model": current, "step_up": estate.get("step_up", ""), "approved_rules": estate.get("approved_rules", [])}))
    store.use_model(current, known)
    client = redis.Redis(args.redis, password=Path(args.redis_password).read_text().strip(), decode_responses=True, socket_timeout=1, socket_connect_timeout=1)
    link, live = Link(store, client), Live(run / "output/decisions.jsonl", store)
    tokens = json.loads(Path(args.tokens).read_text(encoding="utf-8"))
    control = Control(store, link, tokens, args.pages, args.models, live, (f"127.0.0.1:{args.port}", f"localhost:{args.port}"))

    def rebuild(decisions):
        events = engine.read_events(run / "input") if (run / "input/events.jsonl").exists() else ((), ())
        return engine.build(estate, *events, decisions, outbound=engine.read_outbound(run / "input"))

    def refresh():
        while True:
            try:
                store.save(rebuild(store.decisions()))
            except Exception as e:
                print(f"control: inventory not refreshed: {type(e).__name__}", flush=True)
            time.sleep(20)

    for job in (link.run, refresh):
        threading.Thread(target=job, daemon=True).start()
    server = make_server(store, rebuild, args.port, live, control, "0.0.0.0")
    print(f"control: ready, open http://127.0.0.1:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
