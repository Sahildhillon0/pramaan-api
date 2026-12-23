import hashlib
import hmac
import json
from pathlib import Path

from control.store import FIRST, ROLES, Refused

KINDS = {".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml"}

RESULTS = Path(__file__).resolve().parent.parent / "eval/results"


class Control:
    def __init__(self, store, link, tokens, pages, models, live, hosts=()):
        self.store, self.link, self.models, self.live, self.hosts = store, link, Path(models), live, tuple(hosts)
        self.people = [(hashlib.sha256(t.encode()).digest(), {"name": p["name"], "role": p["role"]}) for t, p in tokens.items() if p["role"] in ROLES]
        self.files = {"/" + f.relative_to(pages).as_posix(): (f.read_bytes(), KINDS.get(f.suffix, "application/octet-stream")) for f in sorted(Path(pages).rglob("*")) if f.is_file()} if pages else {}
        if "/index.html" in self.files:
            self.files["/"] = self.files["/index.html"]

    def who(self, header):
        given = hashlib.sha256((header or "").removeprefix("Bearer ").encode()).digest()
        return next((p for digest, p in self.people if hmac.compare_digest(digest, given)), None)

    def need(self, who, role):
        if ROLES.index(who["role"]) < ROLES.index(role):
            raise Refused(403, f"this needs the {role} role")

    def model(self):
        path = self.models / f"{self.store.document()['policy']['model']}.json"
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def rules(self, model):
        flows = model.get("flows", {})
        return [{"route": step, "after": r["after"], "once": r["once"], "objects": r["objects"], "people": r["people"]} for steps in flows.values() for step, r in sorted(steps.items())]

    def get(self, path, who):
        if path == "/me":
            return who
        if path == "/actions":
            return {"actions": self.store.actions(), "overrides": self.store.overrides(), "refused": self.live.refused()}
        if path == "/policy":
            model = self.model()
            return {**self.store.policies(), "guards": self.link.guards(), "problem": self.link.problem, "models": sorted(p.stem for p in self.models.glob("m-*.json")), "routes": self.live.preview(), "rules": self.rules(model), "no_owner_data": model.get("no_owner_data", [])}
        if path == "/evaluation":
            return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(RESULTS.glob("*.json"))}
        if path == "/audit":
            self.need(who, "analyst")
            return {"audit": self.store.audit()}
        return None

    def post(self, path, body, who):
        reason = str(body.get("reason", "")).strip()[:300]
        known = path in ("/policy", "/policy/rollback", "/policy/kill-switch", "/overrides") or path.startswith(("/actions/", "/overrides/"))
        if not known:
            return None
        self.need(who, "administrator" if path.startswith("/policy") else "analyst")
        if not reason:
            raise Refused(400, "give a reason, it goes into the audit log")
        done = {}
        if path == "/policy":
            patch = {k: v for k, v in body.items() if k in FIRST}
            if patch.get("model") and patch["model"] not in {p.stem for p in self.models.glob("m-*.json")}:
                raise Refused(400, "no such model version")
            done["version"] = self.store.change(who, patch, reason)
        elif path == "/policy/rollback":
            done["version"] = self.store.rollback(who, reason)
        elif path == "/policy/kill-switch":
            if type(body.get("on")) is not bool:
                raise Refused(400, "on must be true or false")
            self.store.kill(who, body["on"], reason)
        elif path == "/overrides":
            done["id"] = self.store.override(who, body.get("effect"), body.get("scope"), body.get("seconds"), reason)
        elif path.startswith("/overrides/") and path.endswith("/end"):
            self.store.end_override(who, path.removeprefix("/overrides/").removesuffix("/end"), reason)
        elif path.startswith("/actions/") and path.endswith("/cancel"):
            self.store.cancel(who, path.removeprefix("/actions/").removesuffix("/cancel"), reason)
        else:
            return None
        return {"ok": True, "delivered": self.link.deliver(), **done}
