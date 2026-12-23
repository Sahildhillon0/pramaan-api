import json
import threading
import time

CONTROL, ACTIONS, GUARDS, WHOLE = "pramaan:control", "pramaan:actions", "pramaan:guard:", "pramaan:whole"
STALE = 3


# only the background loop talks to Redis, so a dead Redis never holds up a person
class Link:
    def __init__(self, store, client):
        self.store, self.client = store, client
        self.last, self.sent, self.problem = "0", -1, "starting"
        self.wake, self.news = threading.Event(), threading.Condition()
        self.seen, self.seen_at = None, 0.0

    def push(self):
        doc = self.store.document()
        text = json.dumps(doc, sort_keys=True)
        if self.client.get(CONTROL) != text:
            self.client.set(CONTROL, text)
        with self.news:
            self.sent = doc["seq"]
            self.news.notify_all()

    def pull(self):
        # a guard may write first after Redis lost its data, so the stream alone proves nothing
        if not self.client.exists(WHOLE):
            self.last = "0"
            for body in self.store.active_bodies():
                self.client.xadd(ACTIONS, {"action": body})
            self.client.set(WHOLE, "1")
        while batch := self.client.xread({ACTIONS: self.last}, count=500):
            rows = batch[0][1]
            good = []
            for _, fields in rows:
                try:
                    a = json.loads(fields["action"])
                    if a["id"] and a["policy_version"] is not None and a["scope"] and a["created_at"] and a["expires_at"]:
                        good.append(a)
                except (KeyError, TypeError, ValueError):
                    continue
            self.store.keep_actions(good)
            self.last = rows[-1][0]

    # the change is already saved, so False only means it will arrive later
    def deliver(self, seconds=1.0):
        want = self.store.state()["seq"]
        self.wake.set()
        with self.news:
            return self.news.wait_for(lambda: self.sent >= want, seconds)

    def guards(self):
        return self.seen if time.monotonic() - self.seen_at < STALE else None

    def cycle(self):
        self.push()
        self.pull()
        keys = sorted(self.client.scan_iter(GUARDS + "*"))
        self.seen = [json.loads(v) for v in (self.client.mget(keys) if keys else []) if v]
        self.seen_at = time.monotonic()

    def run(self):
        while True:
            self.wake.clear()
            try:
                self.cycle()
                if self.problem:
                    print("control: in sync", flush=True)
                self.problem = ""
            except Exception as e:
                if self.problem != type(e).__name__:
                    self.problem = type(e).__name__
                    print(f"control: ALERT not in sync: {self.problem}", flush=True)
            self.wake.wait(0.3)
