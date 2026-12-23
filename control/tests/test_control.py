import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from control.api import Control
from control.link import ACTIONS, CONTROL, Link
from control.store import Policies, Refused, moment, stamp
from discovery.server import make_server
from learner.live import Live

BOSS, ANA, EVE = ({"name": n, "role": r} for n, r in (("boss", "administrator"), ("ana", "analyst"), ("eve", "viewer")))


class FakeRedis:
    def __init__(self):
        self.data, self.stream, self.down = {}, [], False

    def _up(self):
        if self.down:
            raise ConnectionError

    def get(self, k):
        self._up()
        return self.data.get(k)

    def set(self, k, v):
        self._up()
        self.data[k] = v

    def exists(self, k):
        self._up()
        return k in self.data

    def xadd(self, _, fields):
        self.stream.append((f"{len(self.stream) + 1}", fields))

    def xread(self, ask, count):
        rows = [r for r in self.stream if int(r[0]) > int(ask[ACTIONS])][:count]
        return [[ACTIONS, rows]] if rows else []

    def scan_iter(self, _):
        self._up()
        return []


def action(key="act_1", policy=1, minutes=10):
    at = datetime.now(UTC)
    return {"id": key, "level": "block", "scope": {"identity": "k1.bad", "route": "GET /a/{}", "unowned": True}, "reason": "object_access", "request_id": "r", "risk": 0.9,
            "policy_version": policy, "created_at": stamp(at).replace("+00:00", "Z"), "expires_at": stamp(at + timedelta(minutes=minutes)), "repeat": 0, "created_by": "system"}


class Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.temp.cleanup)
        self.store, self.redis = Policies(Path(self.temp.name, "c.db")), FakeRedis()
        self.link = Link(self.store, self.redis)


class Policy(Base):
    def test_starts_by_watching_only(self):
        d = self.store.document()
        self.assertEqual((d["policy"]["enforce"], d["kill"], d["policy"]["version"]), ([], False, 1))

    def test_rollback_restores_the_version_before_and_ends_its_actions(self):
        self.store.change(BOSS, {"enforce": ["*"]}, "go")
        self.store.keep_actions([action("act_new", 2), action("act_old", 1)])
        keep = self.store.override(ANA, "allow", {"identity": "k1.x"}, 60, "vip")
        self.assertEqual(self.store.rollback(BOSS, "too strict"), 1)
        d = self.store.document()
        self.assertEqual((d["policy"]["enforce"], d["cancelled"], [o["id"] for o in d["overrides"]]), ([], ["act_new"], [keep]))
        with self.assertRaises(Refused):
            self.store.rollback(BOSS, "again")
        self.assertEqual(self.store.change(BOSS, {"enforce": ["GET /a/{}"]}, "retry"), 3)

    def test_bad_policies_are_refused(self):
        for patch in ({"seconds": {"block": 5}}, {"seconds": {"challenge": 5, "rate_limit": 5, "block": 90000}}, {"per_minute": 0}, {"enforce": "all"}, {"strict": ["GET /a"]}, {"other": 1}):
            with self.assertRaises(Refused, msg=str(patch)):
                self.store.change(BOSS, patch, "x")
        self.assertEqual(self.store.state()["version"], 1)

    def test_every_change_is_audited_and_numbered(self):
        before = self.store.state()["seq"]
        self.store.kill(BOSS, True, "too many complaints")
        self.assertTrue(self.store.document()["kill"])
        self.assertEqual(self.store.state()["seq"], before + 1)
        self.assertEqual([(a["actor"], a["what"], a["reason"]) for a in self.store.audit()], [("boss", "kill switch on", "too many complaints")])


class People(Base):
    def test_cancel_also_stops_it_coming_back(self):
        self.store.keep_actions([action()])
        self.store.cancel(ANA, "act_1", "known user")
        d = self.store.document()
        self.assertEqual((d["cancelled"], d["overrides"][0]["effect"], d["overrides"][0]["scope"]), (["act_1"], "allow", action()["scope"]))
        self.store.keep_actions([action()])
        self.assertEqual(self.store.actions()[0]["state"], "cancelled")
        with self.assertRaises(Refused):
            self.store.cancel(ANA, "act_1", "twice")

    def test_wide_or_long_overrides_need_an_administrator(self):
        for scope, seconds in (({"route": "GET /a"}, 60), ({"identity": "k1.a"}, 90000)):
            with self.assertRaises(Refused):
                self.store.override(ANA, "block", scope, seconds, "x")
            self.store.override(BOSS, "block", scope, seconds, "x")
        for scope in ({}, {"user": "a"}, {"unowned": "yes"}, None):
            with self.assertRaises(Refused):
                self.store.override(BOSS, "block", scope, 60, "x")

    def test_expired_overrides_are_not_sent(self):
        key = self.store.override(ANA, "allow", {"identity": "k1.a"}, 60, "x")
        self.store._do(("UPDATE overrides SET expires = ? WHERE id = ?", (stamp(datetime.now(UTC) - timedelta(seconds=1)), key)))
        self.assertEqual(self.store.document()["overrides"], [])


class Models(Base):
    def test_a_policy_always_names_a_model_that_exists(self):
        self.store.use_model("m-1", {"m-1"})
        self.assertEqual(self.store.document()["policy"]["model"], "m-1")
        self.store.use_model("m-2", {"m-1", "m-2"})
        self.assertEqual(self.store.document()["policy"]["model"], "m-1")
        self.store.use_model("m-3", {"m-3"})
        self.assertEqual(self.store.document()["policy"]["model"], "m-3")


class Sharing(Base):
    def test_go_times(self):
        self.assertEqual(stamp(moment("2026-01-05T03:30:00.123456789Z")), "2026-01-05T03:30:00.123456+00:00")
        self.assertEqual(stamp(moment("2026-01-05T09:00:00+05:30")), "2026-01-05T03:30:00.000000+00:00")

    def test_actions_are_kept_and_sent_again_after_redis_loses_them(self):
        self.redis.xadd(ACTIONS, {"action": json.dumps(action())})
        self.redis.xadd(ACTIONS, {"action": "not json"})
        self.link.pull()
        self.assertEqual([a["id"] for a in self.store.actions()], ["act_1"])
        self.redis.stream.clear()
        self.redis.data.clear()
        self.redis.xadd(ACTIONS, {"action": json.dumps({**action("act_2"), "scope": {"identity": "k1.other"}})})
        self.link.pull()
        self.assertEqual({json.loads(f["action"])["id"] for _, f in self.redis.stream}, {"act_1", "act_2"})
        self.assertEqual({a["id"] for a in self.store.actions()}, {"act_1", "act_2"})

    def test_a_change_made_while_redis_is_down_arrives_later(self):
        self.redis.down = True
        threading.Thread(target=self.link.run, daemon=True).start()
        self.store.kill(BOSS, True, "x")
        self.assertFalse(self.link.deliver(0.5))
        self.assertIsNone(self.link.guards())
        self.redis.down = False
        self.assertTrue(self.link.deliver(3))
        self.assertTrue(json.loads(self.redis.data[CONTROL])["kill"])


class Api(Base):
    def setUp(self):
        super().setUp()
        folder = Path(self.temp.name)
        (folder / "pages").mkdir()
        (folder / "pages/index.html").write_text("<title>x</title>")
        live = Live(folder / "d.jsonl", self.store)
        control = Control(self.store, self.link, {"k-boss": BOSS, "k-ana": ANA, "k-eve": EVE}, folder / "pages", folder, live)
        threading.Thread(target=self.link.run, daemon=True).start()
        self.server = make_server(self.store, None, 0, live, control)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, method, path, key="", body=None, extra=None):
        headers = {"Authorization": f"Bearer {key}", "X-Pramaan": "1", **(extra or {})}
        req = urllib.request.Request(f"http://127.0.0.1:{self.server.server_address[1]}{path}", method=method, headers=headers, data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_an_old_failure_does_not_hide_a_database_that_is_back(self):
        fake, store = mock.Mock(OperationalError=OSError), object.__new__(type(self.store))
        store.where, store.failed, store.worked, store.postgres = "postgresql://x", None, 0, True

        def slow_failure(*_, **__):
            fake.connect.side_effect = None
            store._open()
            raise OSError("started while the database was down")

        fake.connect.side_effect = slow_failure
        with mock.patch.dict("sys.modules", {"psycopg": fake, "psycopg.rows": mock.Mock()}):
            with self.assertRaises(OSError):
                store._open()
            store._open()

    def test_a_stopped_database_is_answered_quickly(self):
        class Down(Exception):
            pass
        tries = []

        def connect(*args, **kwargs):
            tries.append(1)
            time.sleep(0.2)
            raise Down("no such host")
        fake = mock.Mock(connect=connect, OperationalError=Down)
        with mock.patch.dict("sys.modules", {"psycopg": fake, "psycopg.rows": mock.Mock()}):
            self.store.postgres = True
            jobs = [threading.Thread(target=self.store_fails) for _ in range(8)]
            began = time.monotonic()
            [j.start() for j in jobs]
            [j.join() for j in jobs]
            self.store.postgres = False
        self.assertLess(time.monotonic() - began, 1)
        self.assertLess(len(tries), 4)

    def store_fails(self):
        with self.assertRaises(Exception):
            self.store.document()

    def test_roles(self):
        change = {"on": True, "reason": "test"}
        for key, get, audit, override, kill in (("", 401, 401, 401, 401), ("wrong", 401, 401, 401, 401), ("k-eve", 200, 403, 403, 403), ("k-ana", 200, 200, 200, 403), ("k-boss", 200, 200, 200, 200)):
            got = (self.call("GET", "/actions", key)[0], self.call("GET", "/audit", key)[0],
                   self.call("POST", "/overrides", key, {"effect": "allow", "scope": {"identity": "k1.a"}, "seconds": 60, "reason": "x"})[0], self.call("POST", "/policy/kill-switch", key, change)[0])
            self.assertEqual(got, (get, audit, override, kill), key)
        self.assertEqual(self.call("GET", "/")[0], 200)
        self.assertEqual((self.call("GET", "/evaluation")[0], sorted(json.loads(self.call("GET", "/evaluation", "k-eve")[1]))), (401, ["akto", "first", "latest"]))
        self.assertEqual(self.call("PATCH", "/findings/x", "k-eve", {"status": "open"})[0], 403)
        self.assertEqual(self.call("POST", "/inventory/merges", "k-eve", {"evidence_id": "a", "api": "b"})[0], 403)

    def test_a_reason_is_needed_and_errors_are_clear(self):
        self.assertEqual(self.call("POST", "/policy/kill-switch", "k-boss", {"on": True})[0], 400)
        self.assertEqual(self.call("POST", "/policy", "k-boss", {"model": "m-none", "reason": "x"})[0], 400)
        self.assertEqual(self.call("POST", "/policy", "k-boss", [1])[0], 400)
        self.assertEqual(self.call("POST", "/actions/none/cancel", "k-ana", {"reason": "x"})[0], 404)
        self.assertEqual(self.call("GET", "/actions", "k-boss", extra={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.call("POST", "/overrides", "k-boss", {"reason": "x"}, {"X-Pramaan": ""})[0], 403)

    def test_change_reaches_redis_at_once(self):
        status, body = self.call("POST", "/policy", "k-boss", {"enforce": ["GET /a/{}"], "reason": "first API"})
        self.assertEqual((status, json.loads(body)), (200, {"ok": True, "delivered": True, "version": 2}))
        self.assertEqual(json.loads(self.redis.data[CONTROL])["policy"]["enforce"], ["GET /a/{}"])


if __name__ == "__main__":
    unittest.main()
