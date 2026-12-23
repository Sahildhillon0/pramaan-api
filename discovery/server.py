import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

PAGE = Path(__file__).with_name("page.html")
MAX_BODY = 10_000


def make_server(store, rebuild, port=8910):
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
                             "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)

        def local(self):
            port = self.server.server_address[1]
            if self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}"):
                return True
            self.send(403, {"error": "local use only"})
            return False

        def do_GET(self):
            if not self.local():
                return
            path = self.path.split("?")[0]
            if path == "/":
                return self.send(200, PAGE.read_bytes(), "text/html")
            inventory = store.inventory()
            if inventory is None:
                return self.send(404, {"error": "run a scan first"})
            if path == "/inventory":
                return self.send(200, {**inventory, "decisions": store.decisions()})
            if path.startswith("/inventory/"):
                key = unquote(path.removeprefix("/inventory/"))
                api = next((a for a in inventory["apis"] if a["id"] == key), None)
                return self.send(200, {**api, "history": store.history(key)}) if api else self.send(404, {"error": "no such API"})
            self.send(404, {"error": "not found"})

        def do_POST(self):
            if not self.local():
                return
            # other sites cannot send this header
            if self.headers.get("X-Pramaan") != "1":
                return self.send(403, {"error": "missing X-Pramaan header"})
            try:
                size = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(size)) if 0 < size <= MAX_BODY else None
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
            self.send(200, {"ok": True})

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
