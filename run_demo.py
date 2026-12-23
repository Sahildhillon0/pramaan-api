import json
import os
import subprocess
import sys
import time
from collections import Counter

import run_s2 as s2
import run_s4 as s4
from discovery import engine
from eval import leakscan
from eval.files import write_json
from run_s0 import PRIVATE, ROOT

POISONED = 74
SHOW = ROOT / "runs/demo.json"


class Demo:
    def __init__(self, keys, slow):
        self.keys, self.slow, self.n, self.bad, self.log = keys, slow, 0, [], []

    def step(self, title, page="findings"):
        self.n += 1
        print(f"\n{self.n}. {title}", flush=True)
        write_json(SHOW, {"n": self.n, "title": title, "page": page, "result": ""})
        self.title, self.page = title, page
        time.sleep(self.slow)

    def see(self, ok, text):
        print(f"   [{'ok' if ok else 'FAIL'}] {text}", flush=True)
        if not ok:
            self.bad.append(f"{self.n}. {text}")
        self.log.append({"step": self.n, "title": self.title, "ok": bool(ok), "result": text})
        write_json(SHOW, {"n": self.n, "title": self.title, "page": self.page, "result": text})
        time.sleep(self.slow)

    def desk(self, method, path, body=None):
        return s4.http(method, s4.DESK + path, self.keys["administrator"], body)["body"]


def play(d):
    people = json.loads((PRIVATE / "planted-dev.json").read_text(encoding="utf-8"))
    person = lambda n: s4.Person(n, people)
    kinds = lambda: {f["kind"]: f for f in d.desk("GET", "/findings")["findings"]}
    found = lambda kind: s4.until(lambda: kind in kinds(), 6) is not None

    d.step("Find every API in code, specifications, deployment files, an Android app and traffic", "inventory")
    friends = [person(n) for n in range(10, 22)]
    # the inventory adds new traffic every 20 seconds
    s4.until(lambda: any(e["source"] == "traffic" for a in d.desk("GET", "/inventory").get("apis", []) for e in a["evidence"]), 40)
    apis = d.desk("GET", "/inventory")["apis"]
    labels, sources = Counter(a["label"] for a in apis), {e["source"] for a in apis for e in a["evidence"]}
    d.see(labels["shadow"] and labels["zombie"] and len(sources) >= 6, f"{len(apis)} APIs from {len(sources)} kinds of source ({", ".join(sorted(sources))}): {labels['shadow']} shadow, {labels['zombie']} zombie, {labels['documented']} documented")
    d.see(all(k in apis[0] for k in ("owner", "auth", "exposure", "sensitive")), "each has an owner, sign-in type, exposure and personal data")
    d.step("Show who calls what", "graph")
    d.see(len(d.desk("GET", "/graph")) > 0, "the dependency graph is drawn from the same evidence")

    d.step("Normal customers use the app")
    d.see(all(f.ask("GET", f"/v1/accounts/{f.accounts[0]}")["status"] == 200 for f in friends), f"{len(friends)} people open their own account")

    d.step("Watch mode: one customer opens accounts that belong to others")
    thief = person(41)
    d.see(set(thief.take(friends[:9])) == {200}, "9 accounts read, because every API starts in watch mode")
    d.see(found("object_access"), "finding: reading others' records")

    d.step("Other kinds of abuse")
    for n in range(14):
        s4.http("POST", s4.APP + "/v2/auth/login", body={"username": f"leaked{n}@example.com", "password": "Leaked2026!"}, address="10.66.0.1")
    d.see(found("credential_stuffing"), "password stuffing")
    for n in range(14):
        s4.http("POST", s4.APP + "/v2/auth/otp/send", body={"phone": people["phone"][20 + n]}, address="10.66.0.2")
    d.see(found("flow_flood"), "a flood of one-time codes")
    shopper = person(42)
    order = shopper.ask("POST", "/v2/cart/checkout", {"productId": "9003"})["body"]["orderId"]
    for _ in range(4):
        shopper.ask("POST", "/internal/coupon/apply", {"orderId": order, "coupon": "WELCOME10"})
    d.see(found("flow_abuse"), "one coupon used four times, on a hidden API")
    person(43).ask("GET", "/v2/admin/users")
    d.see(found("role_abuse"), "a customer opening a staff API")
    curious = person(44)
    posts = curious.ask("GET", "/v2/community/posts")["body"]["posts"]
    curious.ask("GET", f"/v2/profiles/{posts[0]['author']['profileId']}/contact?expand=all")
    d.see(found("data_exposure"), "a hidden parameter that returns PAN and card numbers")
    client = person(POISONED)
    for _ in range(3):
        client.ask("GET", "/v2/kyc/status")
    d.see(found("unsafe_provider"), "an unsafe reply from a third party")
    s4.http("GET", s4.APP + "/partner/settlements", partner=people["partner_key"][0], address="10.66.0.3")
    d.see(found("key_misuse"), "a partner's key used from a new address")

    d.step("One attack made of valid calls, shown as one story")
    chain = person(45)
    for p in chain.ask("GET", "/v2/community/posts")["body"]["posts"][5:10]:
        customer = chain.ask("GET", f"/v2/profiles/{p['author']['profileId']}/contact")["body"].get("customerId")
        for a in chain.ask("GET", f"/v1/customers/{customer}")["body"].get("accountIds", []):
            chain.ask("GET", f"/v1/accounts/{a}")
    whole = lambda: max(d.desk("GET", "/findings")["incidents"], key=lambda i: len(i["steps"]), default={"steps": [], "title": ""})
    s4.until(lambda: len(whole()["steps"]) >= 4, 6)
    longest = whole()
    d.see([s["route"].split(" ")[1] for s in longest["steps"]][-3:] == ["/v2/profiles/{}/contact", "/v1/customers/{}", "/v1/accounts/{}"], f"{longest['title']}: {' > '.join(s['route'] for s in longest['steps'])}")

    d.step("Turn enforcement on for one API", "enforcement")
    d.desk("POST", "/policy", {"enforce": [s4.V1], "reason": "demo: attack seen on the old accounts API"})
    hostile = lambda: thief.ask("GET", f"/v1/accounts/{friends[9].accounts[0]}")["status"]
    took = s4.until(lambda: hostile() == 403)
    d.see(took is not None, f"the attacker is blocked after {took} s")
    d.see(thief.ask("GET", f"/v1/accounts/{thief.accounts[0]}")["status"] == 200, "the attacker can still open their own account")
    d.see(all(f.ask("GET", f"/v1/accounts/{f.accounts[0]}")["status"] == 200 for f in friends), f"{len(friends)} other customers notice nothing")

    d.step("Undo it: cancel, roll back, kill switch", "enforcement")
    active = lambda: [a for a in d.desk("GET", "/actions")["actions"] if a["state"] == "active"]
    s4.until(active, 5)
    mine = active()[0]
    d.see(mine["expires_at"] > mine["created_at"], "the block names one user, one API and an end time")
    d.desk("POST", f"/actions/{mine['id']}/cancel", {"reason": "demo"})
    took = s4.until(lambda: hostile() == 200)
    d.see(took is not None, f"cancel frees the user in {took} s")
    d.desk("POST", "/policy", {"enforce": ["*"], "reason": "demo: a policy that is too wide"})
    d.desk("POST", "/policy/rollback", {"reason": "demo"})
    policy = d.desk("GET", "/policy")
    now = next(v for v in policy["versions"] if v["version"] == policy["active"])["body"]["enforce"]
    d.see(now == [s4.V1], "one step brings the last policy back")
    d.desk("POST", "/policy/kill-switch", {"on": True, "reason": "demo"})
    d.see(d.desk("GET", "/policy")["kill"] is True, "the kill switch stops all enforcement")
    d.desk("POST", "/policy/kill-switch", {"on": False, "reason": "demo over"})
    audit = d.desk("GET", "/audit")["audit"]
    d.see(len(audit) >= 5 and all(a["actor"] and a["reason"] for a in audit), f"{len(audit)} audit entries, each with a person and a reason")

    d.step("What we measured, including what fails", "evaluation")
    results = d.desk("GET", "/evaluation")
    fresh = next(s for s in results["first"]["sets"] if s["name"] == "unseen")
    fast = results["latest"]["latency"][0]
    d.see(True, f"unseen attacks, first score: {fresh['detected']} of {fresh['attacks']} detected, {fresh['normal_disrupted']} of {fresh['normal_requests']} normal requests disrupted")
    d.see(True, f"added time at {fast['rate']} requests a second: {fast['with_guard']['p50_ms'] - fast['envoy_alone']['p50_ms']:.2f} ms at p50, {fast['with_guard']['p99_ms'] - fast['envoy_alone']['p99_ms']:.2f} ms at p99")

    d.step("Privacy: search every log and store for planted personal data", "evaluation")
    sent = set(s4.Person.sent)
    logged = lambda: [x["request_id"] for x in s2.rows(s4.RUN / "live/output/decisions.jsonl")]
    s4.until(lambda: sent <= set(logged()), 3)
    s4.dump()
    needles = leakscan.load_needles(PRIVATE, "dev")
    leaks = leakscan.scan(s4.RUN, needles)
    d.see(not leaks, f"{len(needles)} forms searched in files, PostgreSQL, Redis and logs, {len(leaks)} found")
    ids = logged()
    d.see(sent <= set(ids) and len(ids) == len(set(ids)), f"{len(ids)} requests, each with one logged decision")


def once(slow):
    s4.Person.sent.clear()
    lab = s4.prepare()
    s4.learn(lab, engine.load_estate("lab/estates/paisabank.json"))
    s4.start_control()
    d = Demo(s4.secrets_ready(), slow)
    try:
        play(d)
    finally:
        if "--keep" not in sys.argv:
            s4.compose("down", "-t", "3")
            subprocess.run(["docker", "volume", "rm", "pramaan-check"], capture_output=True)
    return d


def main():
    began = time.monotonic()
    os.chdir(ROOT)
    os.environ["PRAMAAN_RUN"] = "runs/s4"
    PRIVATE.mkdir(exist_ok=True)
    s4.secrets_ready()
    slow = float(next((a.split("=")[1] for a in sys.argv if a.startswith("--pause=")), 0))
    for n in range(2 if "--twice" in sys.argv else 1):
        print(f"\nDemo run {n + 1}, from an empty database")
        d = once(slow)
        if d.bad:
            sys.exit(f"\nDemo failed at: {'; '.join(d.bad)}")
    print(f"\nDemo finished in {time.monotonic() - began:.0f} seconds." + (f" The dashboard stays open at {s4.DESK}. Stop it with: python run_s4.py --stop" if "--keep" in sys.argv else ""))


if __name__ == "__main__":
    main()
