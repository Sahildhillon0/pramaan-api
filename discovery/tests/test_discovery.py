import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from discovery import code, engine, openapi
from discovery.reconcile import evidence_id, match, reconcile
from discovery.server import make_server
from discovery.store import Store


def ev(source, method, path, **extra):
    base = {"source": source, "method": method, "path": path, "location": f"{source}:{path}"}
    if source == "traffic":
        base |= {"host": "h", "requests": 1, "callers": 1, "answered": 1, "status": {"200": 1}, "auth_ok": ["bearer"], "kinds": ["user"],
                 "deprecated": False, "sunset": "", "first_seen": "2026-01-05", "last_seen": "2026-01-05", "seen": {}, "sensitive": []}
    if source == "openapi":
        base |= {"auth": "bearer", "deprecated": False}
    return base | extra


def labels(evidence, decisions=()):
    apis, _, _ = reconcile(evidence, decisions)
    return {a["id"]: a["label"] for a in engine.label(apis, {})}


class CodeTest(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, text in files.items():
                path = Path(d, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            found, gaps = code.scan(d, d)
        return {f"{e['method']} {e['path']}": e["location"] for e in found}, gaps

    def test_go(self):
        found, gaps = self.scan({"a.go": '''
m.HandleFunc("GET /a/{id}", h)
// m.HandleFunc("GET /comment", h)
r.HandleFunc("/b/{id:[0-9]{2}}", wrap(h)).
    Methods("PUT", "OPTIONS")
r.HandleFunc("/c", h)
r.HandleFunc("/d",
    wrap(h, ")")).Methods("GET")
r.PathPrefix("/debug/").Handler(h)''', "a_test.go": 'm.HandleFunc("GET /test", h)', "vendor/v.go": 'm.HandleFunc("GET /vendor", h)'})
        self.assertEqual(found, {"GET /a/{id}": "a.go:2", "PUT /b/{id}": "a.go:4", "ANY /c": "a.go:6", "GET /d": "a.go:7"})
        self.assertEqual(len(gaps), 1)

    def test_spring(self):
        found, _ = self.scan({"C.java": '''
@RequestMapping("/base")
public class C {
  /** @GetMapping("/doc") */
  @GetMapping({"/x", "/y"}) a() {}
  @PostMapping(value = "z/{id:[0-9]+}", produces = "application/json") b() {}
  @RequestMapping(path = "/w", method = RequestMethod.PUT) c() {}
  @DeleteMapping d() {}
}'''})
        self.assertEqual(set(found), {"GET /base/x", "GET /base/y", "POST /base/z/{id}", "PUT /base/w", "DELETE /base"})

    def test_django(self):
        found, gaps = self.scan({
            "site/urls.py": 'urlpatterns = [path("api/", include("shop.urls")), path("admin/", admin.site.urls)]',
            "shop/urls.py": 'urlpatterns = [re_path(r"^orders/(?P<oid>\\d+)$", v.Order.as_view()), path("items/<int:pk>", v.Order.as_view())]',
            "shop/views.py": "class Order(APIView):\n    def get(self, r): pass\n    def put(self, r): pass\n"})
        self.assertEqual(set(found), {"GET /api/orders/{oid}", "PUT /api/orders/{oid}", "GET /api/items/{pk}", "PUT /api/items/{pk}"})
        self.assertEqual(len(gaps), 1)


class OpenApiTest(unittest.TestCase):
    def scan(self, body):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d, "s.json")
            path.write_text(body if isinstance(body, str) else json.dumps(body))
            return openapi.scan(path)

    def test_reads_base_path_auth_fields_and_refs(self):
        [e] = self.scan({"openapi": "3.0.0", "servers": [{"url": "http://x/base"}], "security": [{"k": []}],
                         "components": {"securitySchemes": {"k": {"type": "apiKey"}}, "schemas": {"A": {"properties": {"self": {"$ref": "#/components/schemas/A"}, "id": {}}}}},
                         "paths": {"/a/{id}": {"parameters": [], "get": {"deprecated": True, "responses": {"200": {"content": {"application/json": {"schema": {"type": "array", "items": {"$ref": "#/components/schemas/A"}}}}}}}}}})
        self.assertEqual((e["path"], e["auth"], e["deprecated"]), ("/base/a/{id}", "api_key", True))
        self.assertIn("[].id", e["response_fields"])

    def test_bad_specs_give_a_clear_error(self):
        for bad in ("{", "[]", {"openapi": "3.0.0"}, {"paths": {}}):
            with self.assertRaises(openapi.SpecError):
                self.scan(bad)


class ReconcileTest(unittest.TestCase):
    def test_three_sources_become_one_api(self):
        apis, _, _ = reconcile([ev("traffic", "GET", "/a/{integer}"), ev("code", "GET", "/a/{id}"), ev("openapi", "GET", "/a/{aid}")])
        self.assertEqual([len(a["evidence"]) for a in apis], [3])

    def test_versions_methods_and_words_stay_apart(self):
        api = {"method": "GET", "path": "/v2/a/{id}", "host": None, "fields": set()}
        for method, path in (("GET", "/v1/a/{id}"), ("POST", "/v2/a/{id}"), ("GET", "/v2/b/{id}"), ("GET", "/v2/a")):
            self.assertEqual(match(ev("code", method, path), api)[0], 0.0)

    def test_fixed_route_wins_over_parameter(self):
        apis, _, _ = reconcile([ev("code", "GET", "/users/{id}"), ev("code", "GET", "/users/me"), ev("traffic", "GET", "/users/me")])
        self.assertEqual({a["key"]: len(a["evidence"]) for a in apis}, {"GET /users/{}": 1, "GET /users/me": 2})

    def test_stale_spec_fields_do_not_split_an_api(self):
        rows = [ev("openapi", "GET", "/a/{id}", response_fields=["old"]), ev("code", "GET", "/a/{id}"),
                ev("traffic", "GET", "/a/{integer}", response_fields=["new"])]
        apis, _, _ = reconcile(rows)
        self.assertEqual(len(apis), 1)
        [api] = engine.label(apis, {})
        self.assertEqual((api["label"], api["findings"]), ("documented", ["returns fields missing from the specification: new"]))

    def test_other_hosts_stay_apart(self):
        rows = [ev("traffic", "GET", "/a", host="one"), ev("traffic", "GET", "/a", host="two", location="t2")]
        self.assertEqual(len(reconcile(rows)[0]), 2)

    def test_hidden_words_are_only_suggested(self):
        apis, suggestions, _ = reconcile([ev("openapi", "GET", "/v2/products"), ev("traffic", "GET", "/v2/{word}")])
        self.assertEqual((len(apis), len(suggestions)), (2, 1))

    def test_unanswered_noise_is_not_an_api(self):
        apis, _, unmatched = reconcile([ev("openapi", "GET", "/v2/products"), ev("traffic", "GET", "/v2/{word}", answered=0)])
        self.assertEqual((len(apis), len(apis[0]["evidence"]), len(unmatched)), (1, 1, 1))

    def test_order_of_evidence_does_not_matter(self):
        rows = [ev("traffic", "GET", "/a/{integer}"), ev("code", "GET", "/a/{id}"), ev("openapi", "GET", "/a/{aid}"), ev("code", "GET", "/b")]
        self.assertEqual(reconcile(rows), reconcile(rows[::-1]))


class LabelTest(unittest.TestCase):
    def test_labels(self):
        spec, old = ev("openapi", "GET", "/v2/a"), ev("retired_openapi", "GET", "/v1/old")
        cases = {
            "documented": ([spec], "GET /v2/a"),
            "deprecated": ([ev("openapi", "GET", "/v2/a", deprecated=True)], "GET /v2/a"),
            "shadow": ([spec, ev("traffic", "GET", "/v2/b")], "GET /v2/b"),
            "zombie": ([spec, ev("traffic", "GET", "/v1/a")], "GET /v1/a"),
            "unconfirmed": ([ev("code", "GET", "/v2/c")], "GET /v2/c"),
        }
        for want, (rows, key) in cases.items():
            self.assertEqual(labels(rows)[key], want)
        self.assertEqual(labels([old, ev("traffic", "GET", "/v1/old")])["GET /v1/old"], "zombie")
        self.assertEqual(labels([old, ev("traffic", "GET", "/v1/old", answered=0)])["GET /v1/old"], "unconfirmed")
        self.assertEqual(labels([ev("traffic", "GET", "/x", sunset="2025-06-30")])["GET /x"], "zombie")
        self.assertEqual(labels([ev("traffic", "GET", "/x", sunset="2027-06-30")])["GET /x"], "shadow")

    def test_random_checksum_hits_are_ignored(self):
        def types(matches):
            row = ev("traffic", "GET", "/a", seen={"response ref": 100}, sensitive=[{"where": "response ref", "type": "aadhaar", "matches": matches, "values": 100}])
            return engine.label(reconcile([row])[0], {})[0]["sensitive_types"]
        self.assertEqual((types(10), types(97)), ([], ["aadhaar"]))


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.rows = [ev("openapi", "GET", "/a/{id}"), ev("traffic", "GET", "/a/{integer}")]
        self.temp = tempfile.TemporaryDirectory()
        store = Store(Path(self.temp.name, "i.db"))

        def rebuild(decisions):
            apis, suggestions, unmatched = reconcile(self.rows, decisions)
            return {"estate": "t", "apis": engine.label(apis, {}), "suggestions": suggestions, "gaps": [], "unmatched": []}
        store.save(rebuild([]))
        self.server = make_server(store, rebuild, 0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.temp.cleanup()

    def call(self, path, body=None, **headers):
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", None if body is None else json.dumps(body).encode(), headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def count(self):
        return len(self.call("/inventory")[1]["apis"])

    def test_wrong_merge_can_be_undone_and_restored(self):
        ok, body = {"X-Pramaan": "1"}, {"evidence_id": evidence_id(self.rows[1]), "api": "GET /a/{}"}
        self.assertEqual(self.count(), 1)
        self.assertEqual(self.call("/inventory/merges/undo", body, **ok)[0], 200)
        self.assertEqual(self.count(), 2)
        self.assertEqual(self.call("/inventory/merges/forget", body, **ok)[0], 200)
        self.assertEqual(self.count(), 1)
        history = [h["change"] for h in self.call("/inventory/GET%20%2Fa%2F%7B%7D")[1]["history"]]
        self.assertTrue(any(h.startswith("apart") for h in history))

    def test_graph_is_served_apart(self):
        self.assertNotIn("graph", self.call("/inventory")[1])
        self.assertEqual(self.call("/graph"), (200, {"nodes": [], "edges": []}))

    def test_other_sites_are_refused(self):
        body = {"evidence_id": evidence_id(self.rows[1]), "api": "GET /a/{}"}
        self.assertEqual(self.call("/inventory/merges/undo", body)[0], 403)
        self.assertEqual(self.call("/inventory", Host="evil.example")[0], 403)
        self.assertEqual(self.call("/inventory/merges/undo", {"evidence_id": "nope", "api": "x"}, **{"X-Pramaan": "1"})[0], 409)
        self.assertEqual(self.count(), 1)


class Probes(unittest.TestCase):
    def event(self, path, status, query=()):
        return {"method": "GET", "path": path, "host": "API.bank.local:443", "time": "2026-01-05T10:00:00Z", "status": status, "auth": "none",
                "identity": {"id": "", "kind": "anonymous"}, "source": "s1", "query": list(query)}

    def test_a_refused_probe_is_not_a_shadow_api(self):
        from discovery import traffic
        from discovery.label import label
        from discovery.reconcile import reconcile
        rows = traffic.scan([self.event("/wp-admin", 401), self.event("/v9/export", 200, [{"name": "1", "class": "integer", "value": "k1.x"}])])
        self.assertEqual({r["host"] for r in rows}, {"api.bank.local"})
        apis, _, _ = reconcile(rows)
        labels = {a["path"]: a["label"] for a in label(apis, {}, [])}
        self.assertEqual(labels, {"/wp-admin": "unconfirmed", "/v9/export": "shadow"})


if __name__ == "__main__":
    unittest.main()
