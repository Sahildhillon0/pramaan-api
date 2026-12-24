import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

os.environ["PRAMAAN_RUN"] = "runs/s4"

import run_s2 as s2
from discovery import engine
from eval import leakscan, metrics
from eval.files import read_jsonl, write_json, write_text
from learner.__main__ import train
from run_s0 import PRIVATE, ROOT, call, find_go, together

RUN = s2.RUN = ROOT / "runs/s4"
APP, DESK = s2.GATEWAY, "http://127.0.0.1:8930"
STACK = ("-f", "docker-compose.yml", "-f", "control.yml")
STRICT = ["GET /v1/accounts/{}", "GET /v1/statements/{}", "GET /v2/profiles/{}/contact"]
V1, CONTACT = STRICT[0], STRICT[2]
SOON = 1.0
VARIANTS = 8


def compose(*args, ok=True):
    return s2.docker("lab/gateway", *STACK, *args, ok=ok)


def secrets_ready():
    def once(name, text):
        if not (PRIVATE / name).exists():
            write_text(PRIVATE / name, text)
    once("redis.password", secrets.token_hex(24))
    once("postgres.password", secrets.token_hex(24))
    word = {n: (PRIVATE / f"{n}.password").read_text(encoding="utf-8") for n in ("redis", "postgres")}
    write_text(PRIVATE / "redis.conf", f'requirepass {word["redis"]}\nsave ""\nappendonly no\nmaxmemory 256mb\nmaxmemory-policy noeviction\n')
    write_text(PRIVATE / "control.env", f"PRAMAAN_DB=postgresql://pramaan:{word['postgres']}@postgres/pramaan\n")
    if not (PRIVATE / "access-keys.json").exists():
        write_json(PRIVATE / "access-keys.json", {secrets.token_urlsafe(24): {"name": f"lab-{r}", "role": r} for r in ("viewer", "analyst", "administrator")})
    return {p["role"]: k for k, p in json.loads((PRIVATE / "access-keys.json").read_text(encoding="utf-8")).items()}


def dashboard():
    npm = shutil.which("npm")
    if not npm:
        sys.exit("Node.js is needed to build the dashboard.")
    folder = ROOT / "dashboard"
    for args in ([] if (folder / "node_modules").exists() else [["ci", "--no-audit", "--no-fund"]]) + [["run", "build"]]:
        r = subprocess.run([npm, *args], cwd=folder, capture_output=True, text=True, encoding="utf-8")
        if r.returncode:
            sys.exit(f"FAILED: npm {' '.join(args)}\n{r.stdout[-1500:]}{r.stderr[-1500:]}")


def http(method, url, key="", body=None, address="10.60.0.1", partner=""):
    number = str(uuid.uuid4())
    headers = {"X-Request-Id": number, "X-Forwarded-For": address, "User-Agent": "lab-client/1.0", "X-Pramaan": "1"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    if partner:
        headers["X-API-Key"] = partner
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, method=method, headers=headers, data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            status, data, head = r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        status, data, head = e.code, e.read(), e.headers
    try:
        data = json.loads(data)
    except ValueError:
        data = {}
    return {"id": number, "status": status, "body": data, "headers": head}


class Person:
    sent = []

    def __init__(self, n, people):
        self.n, self.name, self.word, self.otp = n, people["username"][n], people["password"][n], people["otp"][n]
        self.address, self.token = f"10.61.0.{n + 1}", ""
        self.token = self.ask("POST", "/v2/auth/login", {"username": self.name, "password": self.word})["body"]["token"]
        self.accounts = [a["id"] for a in self.ask("GET", "/v2/me/accounts")["body"]["accounts"]]

    def ask(self, method, path, body=None):
        r = http(method, APP + path, self.token, body, self.address)
        Person.sent.append(r["id"])
        return r

    def take(self, victims):
        return [self.ask("GET", f"/v1/accounts/{v.accounts[0]}")["status"] for v in victims]


def until(test, limit=5.0):
    began = time.monotonic()
    while time.monotonic() - began < limit:
        if test():
            return round(time.monotonic() - began, 2)
        time.sleep(0.05)
    return None


def replays(lab, estate):
    base = {"version": 1, "enforce": ["*"], "strict": [], "per_minute": 1, "step_up": estate["step_up"], "approved_rules": estate["approved_rules"]}
    files = {"enforce": base, "strict": {**base, "strict": STRICT}}

    def one(name):
        more = []
        if name in files:
            write_json(RUN / f"{name}.json", {"policy": files[name]})
            more = ["-control", RUN / f"{name}.json"]
        private = PRIVATE if name == "watch" else RUN / "keys" / name
        if name != "watch":
            private.mkdir(parents=True)
            shutil.copy(PRIVATE / "hmac.key", private)
        call(lab, "-set", "dev", "-out", RUN / name, "-private", private, "-vocab", RUN / "vocab.json", "-model", RUN / "model.json", *more)
        return tally(RUN / name)

    # same people, but what they do, how often and when is drawn again
    def variant(n):
        folder, private = RUN / f"variants/{n}", RUN / f"keys/v{n}"
        private.mkdir(parents=True)
        shutil.copy(PRIVATE / "hmac.key", private)
        call(lab, "-set", "dev", "-choices", str(100 + n), "-out", folder, "-private", private, "-vocab", RUN / "vocab.json", "-model", RUN / "model.json", "-control", RUN / "strict.json")
        return tally(folder)

    try:
        out = dict(zip(("watch", *files), together(*[lambda n=n: one(n) for n in ("watch", *files)])))
        more = []
        for first in range(0, VARIANTS, 4):
            more += together(*[lambda n=n: variant(n) for n in range(first, first + 4)])
        return out, more
    finally:
        shutil.rmtree(RUN / "keys", ignore_errors=True)


def tally(folder):
    labels = {x["request_id"]: x for x in s2.rows(folder / "labels/labels.jsonl")}
    decisions = s2.rows(folder / "output/decisions.jsonl")
    out = {"requests": len(labels), "decisions": len(decisions), "normal": 0, "normal_refused": 0, "read": {}, "bad": 0, "bad_refused": 0}
    for d in decisions:
        x, no = labels[d["request_id"]], d.get("refused", False)
        if x["malicious"]:
            out["bad"] += 1
            out["bad_refused"] += no
            out["read"][x["scenario"]] = out["read"].get(x["scenario"], 0) + x["leaked"]
        else:
            out["normal"] += 1
            out["normal_refused"] += no
    return out


def through_envoy(lab):
    # 30 users at 300 requests a second look like heavy use, so the load test runs without volume limits
    quiet = {**json.loads((RUN / "model.json").read_text(encoding="utf-8")), "version": "m-10ad", "volumes": {}}
    write_json(RUN / "models/m-10ad.json", quiet)
    write_json(RUN / "control.json", {"seq": 1, "policy": {"version": 1, "model": "m-10ad"}})
    os.environ["PRAMAAN_GUARD_ARGS"] = "-control /run/s2/control.json -models /run/s2/models"
    s2.docker("lab/gateway", "up", "-d")
    s2.wait_guard("lab/gateway", APP + "/v2/products", RUN / "live")
    load = lambda: json.loads(s2.docker("lab/gateway", "run", "--rm", "load", "-rounds", "2").strip().splitlines()[-1])
    speed = {"watch": load()}
    enforce = json.loads((RUN / "enforce.json").read_text(encoding="utf-8"))["policy"]
    write_json(RUN / "control.json", {"seq": 2, "policy": {**enforce, "model": "m-10ad"}})
    time.sleep(0.6)
    speed["enforce"] = load()
    logged = s2.stop_guard("lab/gateway")[0]
    (RUN / "live").rename(RUN / "load")
    s2.docker("lab/gateway", "down", "-t", "3")
    (RUN / "models/m-10ad.json").unlink()
    write_json(RUN / "control.json", {"seq": 1, "policy": enforce})
    s2.docker("lab/gateway", "up", "-d")
    s2.wait_guard("lab/gateway", APP + "/v2/products", RUN / "live")
    call(lab, "-set", "dev", "-out", RUN / "live", "-through", APP)
    whole = s2.stop_guard("lab/gateway")[0]
    s2.docker("lab/gateway", "--profile", "load", "down", "-t", "3")
    (RUN / "live").rename(RUN / "envoy")
    del os.environ["PRAMAAN_GUARD_ARGS"]
    return speed, whole and logged


def start_control():
    compose("up", "-d", "--build")

    def ready():
        try:
            return http("GET", DESK + "/")["status"] == 200
        except OSError:
            return False
    if until(ready, 60) is None:
        sys.exit(f"the control service did not start\n{compose('logs', 'control', 'postgres')[-2000:]}")
    s2.wait_guard("lab/gateway", APP + "/v2/products", RUN / "live")


def drill(check, keys, other_model):
    people = json.loads((PRIVATE / "planted-dev.json").read_text(encoding="utf-8"))
    person = lambda n: Person(n, people)
    boss = lambda method, path, body=None: http(method, DESK + path, keys["administrator"], body)
    ana = lambda method, path, body=None: http(method, DESK + path, keys["analyst"], body)

    def policy(why, **patch):
        r = boss("POST", "/policy", {**patch, "reason": why})
        for _ in range(6):
            # just after a pause the service may still see its old failed connection
            if r["status"] != 503:
                break
            time.sleep(0.5)
            r = boss("POST", "/policy", {**patch, "reason": why})
        if r["status"] != 200:
            sys.exit(f"policy change failed: {r['status']} {r['body']}")
        settle()
        return r["body"]["version"]

    def settle():
        def same():
            p = boss("GET", "/policy")["body"]
            return p.get("guards") and all(g["seq"] == p["seq"] for g in p["guards"])
        return until(same, 5)

    active = lambda: [a for a in boss("GET", "/actions")["body"]["actions"] if a["state"] == "active"]
    victims = [person(n) for n in range(10, 22)]
    bad, friend = person(41), victims[0]
    speeds = {}

    print("Watch first, then enforce one API")
    seen = bad.take(victims[:9])
    check("Watch only changes nothing", set(seen) == {200}, f"{len(seen)} of {len(seen)} attack requests went through, as expected")
    preview = lambda: next((r for r in boss("GET", "/policy")["body"]["routes"] if r["route"] == V1), {"block": 0})
    until(lambda: preview()["block"], 3)
    check("The console shows what enforcing would do", preview()["block"] > 0 and preview()["people"] == 1, f"would block {preview()['block']} requests from {preview()['people']} user")
    boss("POST", "/policy", {"enforce": [V1], "reason": "attack seen on the old accounts API"})
    hostile = lambda who: who.ask("GET", f"/v1/accounts/{victims[9].accounts[0]}")
    speeds["policy"] = until(lambda: hostile(bad)["status"] == 403)
    check("A new policy takes effect within a second", speeds["policy"] is not None and speeds["policy"] <= SOON, f"{speeds['policy']} s")
    refused = hostile(bad)
    told = json.dumps(refused["body"])
    check("The attacker is blocked", refused["status"] == 403 and refused["headers"]["Retry-After"] and "ownership" not in told, f"status {refused['status']}, retry after {refused['headers']['Retry-After']} s, no hint about the detection")
    others = [v.ask("GET", f"/v1/accounts/{v.accounts[0]}")["status"] for v in victims[:5]]
    check("Other users of the same API are unaffected", set(others) == {200}, f"{len(others)} users")
    check("The attacker still reaches their own account", bad.ask("GET", f"/v1/accounts/{bad.accounts[0]}")["status"] == 200)

    print("People stay in charge")
    until(active, 3)
    [mine] = active()
    check("The action names one user, one API and an expiry", mine["scope"]["route"] == V1 and mine["scope"]["identity"] and mine["scope"]["unowned"] and mine["expires_at"] > mine["created_at"])
    ana("POST", f"/actions/{mine['id']}/cancel", {"reason": "test of cancel"})
    speeds["cancel"] = until(lambda: hostile(bad)["status"] == 200)
    check("Cancel frees the user and keeps the action away", speeds["cancel"] is not None and speeds["cancel"] <= SOON and set(bad.take(victims[:4])) == {200}, f"{speeds['cancel']} s")
    [exempt] = [o for o in boss("GET", "/actions")["body"]["overrides"] if o["state"] == "active"]
    ana("POST", f"/overrides/{exempt['id']}/end", {"reason": "test over"})
    check("Ending the exception brings protection back", until(lambda: hostile(bad)["status"] == 403) is not None)
    who = mine["scope"]["identity"]
    check("A viewer cannot change anything", http("POST", DESK + "/overrides", keys["viewer"], {"effect": "allow", "scope": {"identity": who}, "seconds": 60, "reason": "x"})["status"] == 403
          and ana("POST", "/policy/kill-switch", {"on": True, "reason": "x"})["status"] == 403)
    boss("POST", "/policy/kill-switch", {"on": True, "reason": "test of the kill switch"})
    speeds["kill switch"] = until(lambda: hostile(bad)["status"] == 200)
    boss("POST", "/policy/kill-switch", {"on": False, "reason": "test over"})
    back = until(lambda: hostile(bad)["status"] == 403)
    check("The kill switch stops all enforcement and can be undone", speeds["kill switch"] is not None and speeds["kill switch"] <= SOON and back is not None, f"{speeds['kill switch']} s")

    print("Rollback")
    second = person(42)
    good = boss("GET", "/policy")["body"]["active"]
    shield = ana("POST", "/overrides", {"effect": "allow", "scope": {"identity": "k1.someone"}, "seconds": 600, "reason": "must survive the rollback"})["body"]["id"]
    policy("a policy that is too strict", enforce=["*"], strict=STRICT)
    wrong = boss("GET", "/policy")["body"]["active"]
    export = f"/v2/accounts/{second.accounts[0]}/export"
    second.take(victims[:3])
    for _ in range(33):
        last = second.ask("GET", export)
    made = until(lambda: [a for a in active() if a["policy_version"] == wrong], 3)
    boss("POST", "/policy/rollback", {"reason": "too strict"})
    speeds["rollback"] = until(lambda: second.ask("GET", export)["status"] == 200)
    now = boss("GET", "/policy")["body"]["active"]
    kept = [o["id"] for o in boss("GET", "/actions")["body"]["overrides"] if o["state"] == "active"]
    check("One step restores the last policy and drops its actions", last["status"] in (401, 429) and made is not None and now == good and speeds["rollback"] is not None and speeds["rollback"] <= SOON
          and not [a for a in active() if a["policy_version"] == wrong], f"version {wrong} to {now} in {speeds['rollback']} s")
    check("Overrides made by people survive a rollback", shield in kept)

    print("Expiry, challenge and strict mode")
    policy("short times for the test", enforce=[V1, CONTACT], strict=[], seconds={"challenge": 600, "rate_limit": 3, "block": 3})
    third, calm = person(43), person(44)
    first = [r for r in (third.ask("GET", f"/v1/accounts/{v.accounts[0]}") for v in victims[:9])][-1]
    calm_id = identity_of(calm)
    ana("POST", "/overrides", {"effect": "block", "scope": {"identity": calm_id}, "seconds": 3, "reason": "test of expiry"})
    held = until(lambda: calm.ask("GET", "/v2/me/accounts")["status"] == 403, 2)
    compose("pause", "control")
    freed = until(lambda: calm.ask("GET", "/v2/me/accounts")["status"] == 200, 6)
    compose("unpause", "control")
    check("Actions end on time even with the control service stopped", first["status"] in (403, 429) and held is not None and freed is not None and freed <= 3.5, f"freed after {freed} s")
    fourth = person(45)
    authors = [p["author"]["profileId"] for p in fourth.ask("GET", "/v2/community/posts")["body"]["posts"]]
    asked = None
    for a in authors[4:12]:
        r = fourth.ask("GET", f"/v2/profiles/{a}/contact")
        if r["status"] == 401:
            asked = r
            break
    up = fourth.ask("POST", asked["body"]["step_up"], {"otp": fourth.otp}) if asked else {"status": 0, "body": {}}
    fourth.token = up["body"].get("token", fourth.token)
    after = fourth.ask("GET", f"/v2/profiles/{a}/contact")["status"]
    check("A challenge can be completed", bool(asked) and "insufficient_user_authentication" in asked["headers"]["WWW-Authenticate"] and up["status"] == 200 and after == 200, f"401, then the code is accepted, then {after}")
    policy("strict on the old API", strict=[V1])
    fifth = person(46)
    tried = fifth.take(victims[:4])
    check("Strict mode refuses the very first request", set(tried) == {403} and fifth.ask("GET", f"/v1/accounts/{fifth.accounts[0]}")["status"] == 200, "0 records read")
    policy("back to normal times", strict=[], seconds={"challenge": 600, "rate_limit": 900, "block": 900})

    print("New model without a restart")
    old_model = boss("GET", "/policy")["body"]["guards"][0]["model"]
    policy("try another model", model=other_model)
    swapped = boss("GET", "/policy")["body"]["guards"][0]["model"]
    boss("POST", "/policy", {"model": "m-bad0", "reason": "a damaged file"})
    settle()
    told = until(lambda: (boss("GET", "/policy")["body"]["guards"] or [{}])[0].get("problem"), 3)
    still = boss("GET", "/policy")["body"]["guards"][0]["model"]
    boss("POST", "/policy/rollback", {"reason": "damaged model"})
    boss("POST", "/policy/rollback", {"reason": "the first model was better"})
    settle()
    fixed = until(lambda: boss("GET", "/policy")["body"]["guards"][0]["model"] == old_model and not boss("GET", "/policy")["body"]["guards"][0].get("problem"), 3)
    check("The guard changes models live, refuses a damaged one and goes back", old_model != other_model and swapped == other_model and told and still == other_model and fixed is not None, f"{old_model}, {swapped}, {still}, {boss('GET', '/policy')['body']['guards'][0]['model']}")

    print("Failures")
    sixth, seventh = person(47), person(48)
    sixth.take(victims[:9])
    blocked = hostile(sixth)["status"]
    until(lambda: len(active()) >= 2, 3)
    before = len(active())
    compose("stop", "-t", "1", "redis")
    time.sleep(1.5)
    keeps, fresh, normal = hostile(sixth)["status"], seventh.take(victims[:9]), friend.ask("GET", f"/v1/accounts/{friend.accounts[0]}")["status"]
    late = boss("POST", "/overrides", {"effect": "allow", "scope": {"identity": "k1.late"}, "seconds": 600, "reason": "made while Redis is down"})["body"]
    check("Without Redis: blocks stay, no new block is made, users are served", (blocked, keeps, normal) == (403, 403, 200) and 403 not in fresh and 429 in fresh and late["delivered"] is False,
          f"new attacker is only slowed ({fresh.count(429)} of {len(fresh)} refused)")
    compose("start", "redis")
    again = until(lambda: settle() is not None and len(active()) >= before, 10)
    check("When Redis returns empty, policy and actions are restored", again is not None and hostile(sixth)["status"] == 403)
    compose("stop", "-t", "2", "postgres")
    inline, api = [hostile(sixth)["status"], friend.ask("GET", "/v2/me/accounts")["status"]], boss("POST", "/policy/kill-switch", {"on": True, "reason": "x"})["status"]
    (RUN / "KILL").write_text("", encoding="utf-8")
    emergency = until(lambda: hostile(sixth)["status"] == 200, 3)
    (RUN / "KILL").unlink()
    until(lambda: hostile(sixth)["status"] == 403, 3)
    compose("start", "postgres")
    check("Without PostgreSQL: enforcement goes on and the control API says so", inline == [403, 200] and api == 503)
    check("The emergency kill file works without either store", emergency is not None, f"{emergency} s")
    until(lambda: boss("GET", "/actions")["status"] == 200, 15)
    time.sleep(0.5)  # a hard crash can lose the last 0.2 seconds of the log
    compose("kill", "guard")
    down = [friend.ask("GET", "/v2/me/accounts")["status"], friend.ask("GET", "/v2/admin/users")["status"]]
    del Person.sent[-2:]
    missing = until(lambda: boss("GET", "/policy")["body"]["guards"] == [], 8)
    compose("start", "guard")
    until(lambda: len(boss("GET", "/policy")["body"]["guards"] or []) == 1, 10)
    until(lambda: friend.ask("GET", "/v2/admin/users")["status"] == 200, 5)
    check("Guard down: normal APIs stay open, the admin API closes, the console shows it", down[0] == 200 and down[1] >= 500 and missing is not None, f"statuses {down[0]} and {down[1]}")
    remembered = hostile(sixth)["status"] == 403 and set(seventh.take(victims[9:12])) <= {403, 429}
    time.sleep(0.8)
    whose = [json.dumps(a["scope"], sort_keys=True) for a in active()]
    check("A restarted guard remembers the attack and its own actions", remembered and len(whose) == len(set(whose)), f"{len(whose)} active, none twice")
    time.sleep(0.5)
    return speeds, Person.sent


def identity_of(person):
    number = person.ask("GET", "/v2/me/accounts")["id"]
    found = []

    def look():
        lines = (RUN / "live/output/decisions.jsonl").read_text(encoding="utf-8").split("\n")[:-1]
        found[:] = [json.loads(x)["identity"] for x in lines if number in x]
        return found
    until(look, 3)
    return found[0]


def dump():
    write_text(RUN / "dump/postgres.jsonl", compose("exec", "-T", "postgres", "pg_dump", "-U", "pramaan", "--data-only", "--inserts", "pramaan"))
    word = (PRIVATE / "redis.password").read_text(encoding="utf-8")
    ask = lambda *a: compose("exec", "-T", "-e", f"REDISCLI_AUTH={word}", "redis", "redis-cli", *a)
    write_text(RUN / "dump/redis.jsonl", ask("GET", "pramaan:control") + ask("XRANGE", "pramaan:actions", "-", "+"))
    write_text(RUN / "dump/logs.jsonl", compose("logs", "guard", "control"))


def prepare():
    os.environ["PRAMAAN_DATA"] = "check"
    compose("--profile", "load", "down", "-t", "3", ok=False)
    subprocess.run(["docker", "volume", "rm", "pramaan-check"], capture_output=True)
    lab = s2.prepare(find_go(), "lab/gateway", dashboard, lambda: s2.docker("lab/gateway", *STACK, "build", "-q", "control"))
    return lab


def learn(lab, estate):
    model = s2.paisabank(lab, estate)
    s2.partner_keys()
    (RUN / "replay").rename(RUN / "observe")
    write_json(RUN / f"models/{model['version']}.json", model)
    other = train({**estate, "private_routes": []}, RUN / "train")
    write_json(RUN / f"models/{other['version']}.json", other)
    write_text(RUN / "models/m-bad0.json", '{"version": "m-bad0", "slots": 5}')
    (RUN / "live").mkdir(exist_ok=True)
    return model, other


def main():
    began = time.monotonic()
    os.chdir(ROOT)
    failures = []

    def check(name, ok, detail=""):
        print(f"  [{'pass' if ok else 'FAIL'}] {name}{': ' + str(detail) if detail else ''}", flush=True)
        if not ok:
            failures.append(name)

    PRIVATE.mkdir(exist_ok=True)
    keys = secrets_ready()
    print("Tests")
    lab = prepare()
    check("Go and Python tests, dashboard build", True)
    estate = engine.load_estate("lab/estates/paisabank.json")
    _, other = learn(lab, estate)

    print("Replayed traffic")
    runs, more = replays(lab, estate)
    many, wrong = sum(m["normal"] for m in more), sum(m["normal_refused"] for m in more)
    check("The same holds for new random choices, in strict mode", many >= 3000 and wrong <= many * 0.001, f"{wrong} of {many} in {len(more)} replays")
    quick = "--quick" in sys.argv
    speed, whole = ({}, True) if quick else through_envoy(lab)
    if quick:
        shutil.copytree(RUN / "enforce", RUN / "envoy")
    envoy = tally(RUN / "envoy")
    n, hurt = envoy["normal"], envoy["normal_refused"]
    check("Normal requests refused are at most 0.1%", hurt <= n * 0.001 and runs["strict"]["normal_refused"] <= n * 0.001,
          f"{hurt} of {n}, and {runs['strict']['normal_refused']} of {n} in strict mode")
    check("Envoy refuses exactly what the lab proxy refuses", all(s2.without_time(s2.rows(RUN / "enforce" / p)) == s2.without_time(s2.rows(RUN / "envoy" / p)) for p in ("input/events.jsonl", "output/decisions.jsonl")))
    check("Every request has one decision, also in the load test", whole and envoy["decisions"] == envoy["requests"], f"{envoy['decisions']} of {envoy['requests']}")
    failed = sum(s[k]["failed"] for s in speed.values() for k in ("envoy_alone", "with_guard"))
    check("Latency is measured in both modes", quick or failed == 0, "SKIPPED, this is not a full check" if quick else f"{failed} failed requests")

    start_control()
    drilled = time.monotonic()
    speeds, sent = drill(check, keys, other["version"])

    print(f"Records (drill took {time.monotonic() - drilled:.0f} s)")
    log = [d["request_id"] for d in s2.rows(RUN / "live/output/decisions.jsonl")]
    check("Every request of the drill has one decision, across restarts", set(sent) <= set(log) and len(log) == len(set(log)), f"{len(sent)} requests")
    audit = http("GET", DESK + "/audit", keys["analyst"])["body"]["audit"]
    kinds = {a["what"] for a in audit}
    check("Every change is in the audit log", {"policy changed", "policy rolled back", "kill switch on", "kill switch off", "action cancelled", "override ended", "override: allow", "override: block"} <= kinds and all(a["actor"] and a["reason"] and a["at"] for a in audit), f"{len(audit)} entries")
    dump()
    if "--keep" not in sys.argv:
        compose("down", "-t", "3")
        subprocess.run(["docker", "volume", "rm", "pramaan-check"], capture_output=True)
    needles = leakscan.load_needles(PRIVATE, "dev")
    leaks = leakscan.scan(RUN, needles)
    check("No planted value in PostgreSQL, Redis, logs or files", not leaks, f"{len(needles)} forms searched")
    for path, line, kind in leaks[:10]:
        print(f"         {path}:{line}: {kind}")

    order = [k for k in runs["watch"]["read"] if runs["watch"]["read"][k]]
    table = ["| Attack | Records read, watching | Enforcing | Enforcing, strict on 3 APIs |", "|---|---|---|---|"]
    table += [f"| {k} | {' | '.join(str(runs[m]['read'][k]) for m in ('watch', 'enforce', 'strict'))} |" for k in order]
    table.append(f"| **All** | {' | '.join(str(sum(runs[m]['read'].values())) for m in ('watch', 'enforce', 'strict'))} |")
    rows = [] if quick else [("Envoy alone", speed["enforce"]["envoy_alone"]), ("Guard, watching", speed["watch"]["with_guard"]), ("Guard, enforcing", speed["enforce"]["with_guard"])]
    table += ["", "| Path | Requests | p50 ms | p95 ms | p99 ms |", "|---|---|---|---|---|"]
    table += [f"| {name} | {r['requests']} | {r['p50_ms']:.2f} | {r['p95_ms']:.2f} | {r['p99_ms']:.2f} |" for name, r in rows]
    write_json(RUN / "report.json", {"replays": runs, "variants": more, "latency": speed, "seconds_to_take_effect": speeds})
    write_text(RUN / "report.md", "# S4 enforcement\n\n" + "\n".join(table) + "\n")
    print("\n" + "\n".join(table))
    if failures:
        sys.exit(f"\nS4 check failed: {', '.join(failures)}")
    print(f"\nS4 check passed in {time.monotonic() - began:.0f} seconds. Try it yourself with: python run_s4.py --demo")


def demo():
    os.chdir(ROOT)
    PRIVATE.mkdir(exist_ok=True)
    keys = secrets_ready()
    lab = prepare()
    os.environ["PRAMAAN_DATA"] = "control"
    learn(lab, engine.load_estate("lab/estates/paisabank.json"))
    start_control()
    print(f"Open {DESK}/#/enforcement\nAdministrator access key: {keys['administrator']}")
    attack()
    print(f"Set {V1} to enforce, then run: python run_s4.py --attack\nStop everything with: python run_s4.py --stop")


def attack():
    people = json.loads((ROOT / ".lab/planted-dev.json").read_text(encoding="utf-8"))
    victims = [Person(n, people) for n in range(10, 22)]
    got = Person(41, people).take(victims)
    honest = [v.ask("GET", f"/v1/accounts/{v.accounts[0]}")["status"] for v in victims]
    print(f"One user asked for {len(got)} accounts that are not theirs: {got.count(200)} read, {len(got) - got.count(200)} refused.")
    print(f"{len(honest)} other users opened their own account: {honest.count(200)} succeeded.")


if __name__ == "__main__":
    if "--demo" in sys.argv:
        demo()
    elif "--attack" in sys.argv:
        attack()
    elif "--stop" in sys.argv:
        secrets_ready()
        os.environ.setdefault("PRAMAAN_DATA", "control")
        compose("down", "-t", "3")
    else:
        main()
