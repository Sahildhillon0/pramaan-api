import json
import secrets
import threading
import time
from datetime import UTC, datetime, timedelta

from discovery import store as base
from discovery.server import Refused

SCHEMA = base.SCHEMA + """
CREATE TABLE IF NOT EXISTS policies (version INTEGER PRIMARY KEY, parent INTEGER, body TEXT NOT NULL, at TEXT, actor TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER, kill INTEGER, seq INTEGER);
CREATE TABLE IF NOT EXISTS overrides (id TEXT PRIMARY KEY, effect TEXT, scope TEXT, at TEXT, expires TEXT, actor TEXT, reason TEXT, ended TEXT, ended_by TEXT);
CREATE TABLE IF NOT EXISTS actions (id TEXT PRIMARY KEY, body TEXT, policy INTEGER, at TEXT, expires TEXT, ended TEXT, ended_by TEXT);
CREATE TABLE IF NOT EXISTS audit (id TEXT PRIMARY KEY, at TEXT, actor TEXT, role TEXT, what TEXT, target TEXT, reason TEXT);
"""
ROLES = ("viewer", "analyst", "administrator")
FIRST = {"model": "", "enforce": [], "strict": [], "approved_rules": [], "not_releases": [],
         "seconds": {"challenge": 600, "rate_limit": 900, "block": 900}, "per_minute": 1, "step_up": ""}
LISTS = ("enforce", "strict", "approved_rules", "not_releases")
SCOPE = ("identity", "source", "target", "route", "family", "unowned")
DAY = 86400


def stamp(at):
    return at.astimezone(UTC).isoformat(timespec="microseconds")


def moment(text):
    # Go writes up to nine digits, Python reads six
    text = text.replace("Z", "+00:00")
    if "." in text:
        head, tail = text.split(".", 1)
        digits = tail[:next((i for i, c in enumerate(tail) if not c.isdigit()), len(tail))]
        text = f"{head}.{digits[:6].ljust(6, '0')}{tail[len(digits):]}"
    return datetime.fromisoformat(text)


def check_policy(p):
    if set(p) != set(FIRST):
        raise Refused(400, f"a policy has exactly these parts: {', '.join(sorted(FIRST))}")
    for name in LISTS:
        if not isinstance(p[name], list) or len(p[name]) > 1000 or any(not isinstance(r, str) or not 0 < len(r) <= 300 for r in p[name]):
            raise Refused(400, f"{name} must be a list of APIs")
    s = p["seconds"]
    if not isinstance(s, dict) or set(s) != set(FIRST["seconds"]) or any(type(v) is not int or not 1 <= v <= DAY for v in s.values()):
        raise Refused(400, "seconds needs challenge, rate_limit and block, each from 1 second to 24 hours")
    if type(p["per_minute"]) is not int or not 1 <= p["per_minute"] <= 600:
        raise Refused(400, "per_minute must be from 1 to 600")
    if not isinstance(p["step_up"], str) or not isinstance(p["model"], str) or len(p["step_up"]) > 200:
        raise Refused(400, "step_up and model must be text")
    if set(p["strict"]) - set(p["enforce"]) and "*" not in p["enforce"]:
        raise Refused(400, "a strict API must also be enforced")


class Policies(base.Store):
    schema = SCHEMA

    def __init__(self, where, first=None):
        super().__init__(where)
        self.lock = threading.RLock()
        self._do(("INSERT INTO policies VALUES (1, NULL, ?, ?, 'system', 'first policy, watch only') ON CONFLICT (version) DO NOTHING", (json.dumps({**FIRST, **(first or {})}), base.now())),
                 ("INSERT INTO state VALUES (1, 1, 0, 1) ON CONFLICT (id) DO NOTHING", ()))

    def state(self):
        return self._all("SELECT * FROM state")[0]

    def _policy(self, version):
        rows = self._all("SELECT * FROM policies WHERE version = ?", version)
        return {**rows[0], "body": json.loads(rows[0]["body"])} if rows else None

    def _audit(self, who, what, target, reason):
        return ("INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?)", (f"{time.time_ns():020d}{secrets.token_hex(3)}", base.now(), who["name"], who["role"], what, target, reason))

    def note(self, who, what, target, reason=""):
        self._do(self._audit(who, what, target, reason))

    def audit(self, limit=100):
        return self._all("SELECT * FROM audit ORDER BY id DESC LIMIT ?", limit)

    BUMP = ("UPDATE state SET seq = seq + 1", ())

    # what every guard needs to know, in one message
    def document(self):
        with self.lock:
            s, at = self.state(), base.now()
            live = self._all("SELECT * FROM overrides WHERE ended IS NULL AND expires > ? ORDER BY at", at)
            gone = self._all("SELECT id FROM actions WHERE ended IS NOT NULL AND expires > ? ORDER BY id", at)
            return {"seq": s["seq"], "kill": bool(s["kill"]), "policy": {"version": s["version"], **self._policy(s["version"])["body"]},
                    "overrides": [{"id": o["id"], "effect": o["effect"], "scope": json.loads(o["scope"]), "created_at": o["at"], "expires_at": o["expires"]} for o in live],
                    "cancelled": [a["id"] for a in gone]}

    def policies(self):
        s = self.state()
        rows = self._all("SELECT * FROM policies ORDER BY version DESC LIMIT 50")
        return {"active": s["version"], "kill": bool(s["kill"]), "seq": s["seq"], "versions": [{**r, "body": json.loads(r["body"])} for r in rows]}

    def change(self, who, patch, reason):
        with self.lock:
            s = self.state()
            old = self._policy(s["version"])["body"]
            body = {**old, **patch}
            check_policy(body)
            if body == old:
                raise Refused(409, "nothing would change")
            version = self._all("SELECT MAX(version) AS n FROM policies")[0]["n"] + 1
            self._do(("INSERT INTO policies VALUES (?, ?, ?, ?, ?, ?)", (version, s["version"], json.dumps(body), base.now(), who["name"], reason)),
                     ("UPDATE state SET version = ?, seq = seq + 1", (version,)), self._audit(who, "policy changed", f"version {version}", reason))
            return version

    def use_model(self, version, known):
        if self._policy(self.state()["version"])["body"]["model"] not in known:
            self.change({"name": "system", "role": "administrator"}, {"model": version}, "the model files were replaced")

    def rollback(self, who, reason):
        with self.lock:
            bad = self._policy(self.state()["version"])
            if bad["parent"] is None:
                raise Refused(409, "this is the first policy")
            self._do(("UPDATE state SET version = ?, seq = seq + 1", (bad["parent"],)),
                     ("UPDATE actions SET ended = ?, ended_by = ? WHERE policy = ? AND ended IS NULL AND expires > ?", (base.now(), who["name"], bad["version"], base.now())),
                     self._audit(who, "policy rolled back", f"version {bad['version']} to {bad['parent']}", reason))
            return bad["parent"]

    def kill(self, who, on, reason):
        with self.lock:
            self._do(("UPDATE state SET kill = ?, seq = seq + 1", (int(on),)), self._audit(who, "kill switch " + ("on" if on else "off"), "every API", reason))

    def override(self, who, effect, scope, seconds, reason):
        if effect not in ("allow", "rate_limit", "block"):
            raise Refused(400, "effect must be allow, rate_limit or block")
        if not isinstance(scope, dict) or not scope or set(scope) - set(SCOPE) or any(not (v is True if k == "unowned" else isinstance(v, str) and 0 < len(v) <= 300) for k, v in scope.items()):
            raise Refused(400, f"scope needs one or more of {', '.join(SCOPE)}")
        if type(seconds) is not int or not 1 <= seconds <= 30 * DAY:
            raise Refused(400, "seconds must be from 1 second to 30 days")
        wide = not {"identity", "source", "target"} & set(scope)
        if (wide or seconds > DAY) and who["role"] != "administrator":
            raise Refused(403, "only an administrator can cover every user of an API or go beyond 24 hours")
        key, at = "ovr_" + secrets.token_hex(6), datetime.now(UTC)
        with self.lock:
            self._do(self._new_override(key, effect, scope, at, at + timedelta(seconds=seconds), who, reason), self.BUMP, self._audit(who, f"override: {effect}", json.dumps(scope), reason))
        return key

    def _new_override(self, key, effect, scope, at, expires, who, reason):
        return ("INSERT INTO overrides VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)", (key, effect, json.dumps(scope), stamp(at), stamp(expires), who["name"], reason))

    def end_override(self, who, key, reason):
        with self.lock:
            if not self._all("SELECT id FROM overrides WHERE id = ? AND ended IS NULL AND expires > ?", key, base.now()):
                raise Refused(404, "no such active override")
            self._do(("UPDATE overrides SET ended = ?, ended_by = ? WHERE id = ?", (base.now(), who["name"], key)), self.BUMP, self._audit(who, "override ended", key, reason))

    # without an exception the next odd request would bring the action straight back
    def cancel(self, who, key, reason):
        with self.lock:
            rows = self._all("SELECT * FROM actions WHERE id = ? AND ended IS NULL AND expires > ?", key, base.now())
            if not rows:
                raise Refused(404, "no such active action")
            scope = json.loads(rows[0]["body"])["scope"]
            self._do(("UPDATE actions SET ended = ?, ended_by = ? WHERE id = ?", (base.now(), who["name"], key)),
                     self._new_override("ovr_" + secrets.token_hex(6), "allow", scope, datetime.now(UTC), moment(rows[0]["expires"]), who, f"cancelled {key}: {reason}"),
                     self.BUMP, self._audit(who, "action cancelled", key, reason))

    def keep_actions(self, actions):
        self._do(*(("INSERT INTO actions VALUES (?, ?, ?, ?, ?, NULL, NULL) ON CONFLICT (id) DO UPDATE SET body = excluded.body, expires = excluded.expires",
                    (a["id"], json.dumps(a), a["policy_version"], stamp(moment(a["created_at"])), stamp(moment(a["expires_at"])))) for a in actions))

    def actions(self, limit=200):
        at = base.now()
        rows = self._all("SELECT * FROM actions ORDER BY at DESC, id LIMIT ?", limit)
        return [{**json.loads(r["body"]), "ended_at": r["ended"], "ended_by": r["ended_by"],
                 "state": "cancelled" if r["ended"] else "active" if r["expires"] > at else "expired"} for r in rows]

    def active_bodies(self):
        return [r["body"] for r in self._all("SELECT body FROM actions WHERE ended IS NULL AND expires > ? ORDER BY at", base.now())]

    def overrides(self, limit=200):
        at = base.now()
        return [{**r, "scope": json.loads(r["scope"]), "state": "ended" if r["ended"] else "active" if r["expires"] > at else "expired"}
                for r in self._all("SELECT * FROM overrides ORDER BY at DESC LIMIT ?", limit)]
