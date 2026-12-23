import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

PAGES = {"/": ("page.html", "text/html"), "/review": ("review.html", "text/html"), "/map": ("map.html", "text/html"),
         "/style.css": ("style.css", "text/css"), "/graph.js": ("graph.js", "text/javascript")}
STATUSES = ("open", "confirmed", "dismissed", "allowed")
MAX_BODY = 100_000
UNSAFE = "'unsafe-inline' "


class Refused(Exception):
    def __init__(self, status, text):
        super().__init__(text)
        self.status = status


LOCAL = {"name": "local", "role": "administrator"}


def make_server(store, rebuild, port=8910, live=None, control=None, address="127.0.0.1"):
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send(self, status, body, kind="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", f"{kind}; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy",
                             f"default-src 'none'; script-src {'' if control else UNSAFE}'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)

        def local(self):
            port = self.server.server_address[1]
            if self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}", *(control.hosts if control else ())):
                return True
            self.send(403, {"error": "local use only"})
            return False

        def signed_in(self, role="viewer"):
            self.person = control.who(self.headers.get("Authorization")) if control else LOCAL
            if not self.person:
                self.send(401, {"error": "sign in with your access key"})
                return False
            if control:
                try:
                    control.need(self.person, role)
                except Refused as e:
                    self.send(e.status, {"error": str(e)})
                    return False
            return True

        def read(self):
            body = json.loads(self.raw) if self.raw else None
            if not isinstance(body, dict):
                raise ValueError("need a JSON object")
            return body

        # PostgreSQL may be down while the guard keeps working
        def guarded(self, run):
            # answering before the body is read makes Windows drop the connection
            size = self.headers.get("Content-Length", "0")
            size = int(size) if size.isdecimal() else 0
            self.raw = self.rfile.read(min(size, MAX_BODY + 1))
            if size > MAX_BODY:
                self.close_connection = True
                return self.send(413, {"error": "too much data"})
            if not self.local():
                return
            try:
                run()
            except Refused as e:
                self.send(e.status, {"error": str(e)})
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as e:
                print(f"server: {type(e).__name__}", flush=True)
                self.send(503, {"error": "storage is not reachable, try again"})

        def do_GET(self):
            self.guarded(self.show)

        def do_PATCH(self):
            self.guarded(self.patch)

        def do_POST(self):
            self.guarded(self.post)

        def show(self):
            path = self.path.split("?")[0]
            if control and path in control.files:
                return self.send(200, *control.files[path])
            if not control and path in PAGES:
                name, kind = PAGES[path]
                return self.send(200, Path(__file__).with_name(name).read_bytes(), kind)
            if not self.signed_in("analyst" if path == "/decisions" else "viewer"):
                return
            if control and (body := control.get(path, self.person)) is not None:
                return self.send(200, body)
            if path == "/findings":
                return self.send(200, live.findings() if live else {"findings": [], "incidents": [], "decisions": 0})
            if path == "/decisions":
                query = {k: v[-1] for k, v in parse_qs(urlsplit(self.path).query).items()}
                return self.send(200, {"decisions": live.search(query) if live else []})
            inventory = store.inventory()
            if inventory is None:
                return self.send(404, {"error": "run a scan first"})
            drawn = inventory.pop("graph", {"nodes": [], "edges": []})
            if path == "/graph":
                return self.send(200, drawn)
            if path == "/inventory":
                return self.send(200, {**inventory, "decisions": store.decisions()})
            if path.startswith("/inventory/"):
                key = unquote(path.removeprefix("/inventory/"))
                api = next((a for a in inventory["apis"] if a["id"] == key), None)
                return self.send(200, {**api, "history": store.history(key)}) if api else self.send(404, {"error": "no such API"})
            self.send(404, {"error": "not found"})

        def patch(self):
            if not self.signed_in("analyst"):
                return
            if self.headers.get("X-Pramaan") != "1":
                return self.send(403, {"error": "missing X-Pramaan header"})
            try:
                body = self.read()
                status, comment = body["status"], str(body.get("comment", ""))[:300]
            except (ValueError, KeyError, TypeError):
                return self.send(400, {"error": "need a status"})
            key = self.path.removeprefix("/findings/")
            if status not in STATUSES:
                return self.send(400, {"error": f"status must be one of {', '.join(STATUSES)}"})
            if not live or key not in {f["id"] for f in live.findings()["findings"]}:
                return self.send(404, {"error": "no such finding"})
            store.review(key, status, comment)
            if control:
                store.note(self.person, f"finding marked {status}", key, comment)
            self.send(200, {"ok": True})

        def post(self):
            if not self.signed_in():
                return
            # other sites cannot send this header
            if self.headers.get("X-Pramaan") != "1":
                return self.send(403, {"error": "missing X-Pramaan header"})
            try:
                body = self.read()
            except (ValueError, TypeError):
                return self.send(400, {"error": "need a JSON object"})
            if control:
                if (answer := control.post(self.path, body, self.person)) is not None:
                    return self.send(200, answer)
                control.need(self.person, "analyst")
            try:
                evidence, api, reason = body["evidence_id"], body["api"], str(body.get("reason", ""))[:300]
            except (ValueError, KeyError, TypeError):
                return self.send(400, {"error": "need evidence_id and api"})
            kind = {"/inventory/merges": "join", "/inventory/merges/undo": "apart", "/inventory/merges/forget": "forget"}.get(self.path)
            if not kind:
                return self.send(404, {"error": "not found"})
            with lock:
                apis = {a["id"]: a for a in (store.inventory() or {"apis": []})["apis"]}
                merged = [e["id"] for e in apis.get(api, {"evidence": []})["evidence"]][1:]
                known = {e["id"] for a in apis.values() for e in a["evidence"]}
                past = {(d["evidence_id"], d["api"]) for d in store.decisions()}
                valid = {"join": api in apis and evidence in known, "apart": evidence in merged, "forget": (evidence, api) in past}[kind]
                if not valid:
                    return self.send(409, {"error": "that evidence is not in a state where this is possible"})
                store.decide(evidence, api, kind, reason)
                store.save(rebuild(store.decisions()))
                if control:
                    store.note(self.person, f"inventory: {kind}", api, reason)
            self.send(200, {"ok": True})

    return ThreadingHTTPServer((address, port), Handler)
