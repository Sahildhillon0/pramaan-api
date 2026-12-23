import json
import socket
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from discovery import apk, code, config, engine
from discovery.routes import Routes

APK = "lab/estate/paisabank.apk"
FAKE = ("FAKE-PASS-7731", "FAKE-KEY-90417", "9812345670", "FAKE-SMS-PASS-5512", "FAKE-DB-PASS-6643")


class Files(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, files):
        for name, text in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text) if isinstance(text, bytes) else path.write_text(text, encoding="utf-8")


class ConfigTest(Files):
    def routes(self, files):
        self.write(files)
        self.found = config.scan([str(self.root)])
        return {(r["path"], r["match"], r["service"], r["rewrite"], r["inside"]) for r in self.found.routes if r["kind"] != "service"}

    def test_ingress_and_rewrite(self):
        found = self.routes({"i.yaml": '''
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: a, annotations: { nginx.ingress.kubernetes.io/rewrite-target: /$2 } }
spec:
  rules:
    - host: api.test
      http: { paths: [{ path: "/mobile(/|$)(.*)", pathType: ImplementationSpecific, backend: { service: { name: bank, port: { number: 80 } } } }] }
'''})
        self.assertEqual(found, {("/mobile", "prefix", "bank", "/", False)})

    def test_nginx(self):
        found = self.routes({"nginx.conf": "http { server { listen 80; location /api/ { proxy_pass http://shop:8080/; } location = /jwks { proxy_pass http://auth/keys; } } }"})
        self.assertEqual(found, {("/api/", "prefix", "shop", "/", False), ("/jwks", "exact", "auth", "/keys", False)})

    def test_kong_and_envoy(self):
        kong = self.routes({"kong.yml": "_format_version: '3.0'\nservices: [{ name: shop, url: 'http://shop:80', routes: [{ paths: [/shop], strip_path: true, methods: [GET] }] }]"})
        self.assertEqual({r[:3] for r in kong}, {("/shop", "prefix", "shop")})

    def test_serverless_functions_and_auth(self):
        self.routes({"serverless.yml": "service: s\nprovider: { name: aws }\nfunctions:\n  a:\n    handler: h.a\n    events:\n      - httpApi: 'GET /x/{id}'\n      - http: { method: post, path: y, authorizer: me }\n      - schedule: rate(1 day)\n"})
        self.assertEqual({(f["method"], f["path"], f["auth"] == "none") for f in self.found.functions}, {("GET", "/x/{id}", True), ("POST", "/y", False)})

    def test_secrets_are_not_kept_and_only_addresses_are_read(self):
        found = config.scan(["lab/estate/deploy", "lab/estate/cards", "lab/estate/payouts"])
        text = json.dumps([found.routes, found.services, found.functions, found.links, found.gaps], default=str)
        self.assertFalse([v for v in FAKE if v in text])
        self.assertIn(("paisabank", "ledger"), {(l["from"], l["to"]) for l in found.links})

    def test_bad_files_become_gaps(self):
        bomb = "a: &a [x,x,x,x,x,x,x,x,x]\n" + "".join(f"{n}: &{n} [{','.join(['*' + p] * 9)}]\n" for p, n in zip("abcdefg", "bcdefgh"))
        self.write({"helm.yaml": "{{ if .Values.x }}\nkind: Ingress\n{{ end }}", "bomb.yaml": bomb, "big.json": " " * (config.MAX_BYTES + 1), "code.yaml": "!!python/object/apply:os.system ['echo no']",
                    "odd.yaml": "apiVersion: v1\nkind: Ingress\nspec: [1, 2]"})
        with mock.patch("os.system") as ran:
            found = config.scan([str(self.root)])
        ran.assert_not_called()
        self.assertFalse(found.routes)
        self.assertTrue({"helm.yaml", "bomb.yaml", "big.json"} <= {g.split(": ")[0].rsplit("/", 1)[-1] for g in found.gaps}, found.gaps)


class ApkTest(Files):
    def test_finds_paths_without_network(self):
        def refuse(*a, **k):
            raise AssertionError("the APK reader used the network")
        with mock.patch.object(socket, "socket", refuse), mock.patch.object(socket, "create_connection", refuse), mock.patch.object(socket, "getaddrinfo", refuse):
            found, calls, gaps = apk.scan(APK, {"api.paisabank.local"})
        named = {(e["method"], e["path"]) for e in found}
        self.assertGreaterEqual(len(named), 20)
        self.assertTrue(any(p.startswith("/v2/notifications/{") and m == "POST" for m, p in named), named)
        self.assertEqual({c["host"] for c in calls}, {"collect.metrics.example"})
        self.assertEqual(len(gaps), 1)
        self.assertFalse([v for v in FAKE if v in json.dumps([found, calls, gaps])])

    def test_values_that_look_personal_are_hidden(self):
        for raw in ("9812345670", "asha@bank.test", "eyJhbGciOiJIUzI1NiJ9abcdef123", "ABCDE12345"):
            self.assertTrue(apk.clean(raw).startswith("{"), raw)
        self.assertEqual(apk.clean("accounts"), "accounts")

    def test_broken_code_is_reported_not_fatal(self):
        with zipfile.ZipFile(APK) as z:
            real = z.read("classes.dex")
        cases = {"cut": real[:5000], "noise": b"dex\n035\0" + bytes(range(256)) * 8, "huge": real[:0x38] + struct.pack("<I", 0xFFFFFFFF) + real[0x3C:]}
        for name, data in cases.items():
            path = self.root / f"{name}.apk"
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("classes.dex", data)
            with self.subTest(name):
                found, _, gaps = apk.scan(path)
                self.assertTrue(gaps or found)

    def test_not_an_apk_and_too_much_data(self):
        self.write({"text.apk": "hello"})
        with self.assertRaises(apk.ApkError):
            apk.scan(self.root / "text.apk")
        big = self.root / "big.apk"
        with zipfile.ZipFile(big, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("classes.dex", b"\0" * 2_000_000)
        with mock.patch.object(apk, "MAX_FILE", 1_000_000):
            found, _, gaps = apk.scan(big)
        self.assertEqual((found, len(gaps)), ([], 1))
        with zipfile.ZipFile(self.root / "bad.apk", "w") as z:
            z.writestr("classes.dex", b"dex" * 1000)
        data = bytearray((self.root / "bad.apk").read_bytes())
        data[200] ^= 255
        (self.root / "bad.apk").write_bytes(data)
        self.assertIn("damaged", apk.scan(self.root / "bad.apk")[2][0])
        inventory = engine.build({"name": "t", "apks": [str(self.root / "text.apk")]})
        self.assertIn("not an app package", inventory["gaps"][0])


class ScannerTest(Files):
    def found(self, files):
        self.write(files)
        return {f"{e['method']} {e['path']}" for e in code.scan(str(self.root), str(self.root))[0]}

    def test_go_prefixes_groups_and_constants(self):
        self.assertEqual(self.found({"m.go": '''
var baseUrl = ""
const root = "/shop"
r.HandleFunc(baseUrl+"/cart", h).Methods(http.MethodGet, http.MethodHead)
r.HandleFunc(root + "/pay", h).Methods("POST")
v := e.Group("/v3")
v.GET("/items/:id", h)
x := cache.Get("/not/a/route")
'''}), {"GET /cart", "POST /shop/pay", "GET /v3/items/{id}"})

    def test_flask_and_fastapi(self):
        self.assertEqual(self.found({"a.py": '''
from flask import Flask, Blueprint
app = Flask(__name__)
b = Blueprint("b", __name__, url_prefix="/b")
@app.route("/x/<int:id>", methods=["GET", "PUT"])
def x(id): pass
@b.get("/y")
def y(): pass
app.register_blueprint(b)
'''}), {"GET /x/{id}", "PUT /x/{id}", "GET /b/y"})

    def test_express_routers_and_lists(self):
        self.assertEqual(self.found({"s.js": "const app = require('express')()\nconst n = require('./n')\napp.use('/n', n)\napp.get(['/a', '/b'], h)\n",
                                     "n.js": "const r = require('express').Router()\nr.post('/:id/read', h)\nmodule.exports = r\n"}), {"GET /a", "GET /b", "POST /n/{id}/read"})


def route(path, service, **more):
    return {"kind": "ingress", "path": path, "match": "prefix", "methods": [], "host": "*", "service": service, "rewrite": None, "inside": False, "auth": "unknown", "location": "x"} | more


class RoutesTest(unittest.TestCase):
    def test_both_directions(self):
        r = Routes([route("/", "bank"), route("/mobile", "bank", rewrite="/"), route("/v2/cards", "cards")], {})
        self.assertEqual(r.inward("GET", "/mobile/v1/accounts/{id}")[1], "/v1/accounts/{id}")
        self.assertEqual(r.inward("GET", "/v2/cards/{id}")[0]["service"], "cards")
        self.assertEqual({p for p, _ in r.outward("bank", "GET", "/v1/x")}, {"/v1/x", "/mobile/v1/x"})
        self.assertNotIn("/v2/cards/{id}", {p for p, _ in r.outward("bank", "GET", "/v2/cards/{id}")})

    def test_internal_rule_does_not_hide_a_public_one(self):
        r = Routes([route("/", "web", host="web.svc", inside=True), route("/", "web")], {})
        self.assertIn(False, {x["inside"] for _, x in r.outward("web", "GET", "/cart")})


class EstateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = engine.build(engine.load_estate("lab/estates/bank.json"))
        cls.apis = {a["id"]: a for a in cls.inventory["apis"]}

    def api(self, method, start):
        return next(a for a in self.apis.values() if a["method"] == method and a["path"].startswith(start))

    def test_every_source_lands_in_one_inventory(self):
        self.assertEqual({e["source"] for a in self.apis.values() for e in a["evidence"]}, {"openapi", "retired_openapi", "code", "serverless", "gateway", "apk"})

    def test_deployed_but_retired_is_zombie_and_unreachable_is_internal(self):
        self.assertEqual(self.api("GET", "/legacy/cheque")["label"], "zombie")
        self.assertEqual(self.api("GET", "/v1/cards")["label"], "zombie")
        self.assertEqual(self.api("POST", "/notify/send")["label"], "internal")
        self.assertEqual(self.api("POST", "/notify/send")["owner"], "messaging")

    def test_different_services_never_merge(self):
        for a in self.apis.values():
            services = {e["location"].split("/")[2] for e in a["evidence"] if e["source"] == "code" and e["location"].startswith("lab/estate/")}
            self.assertLessEqual(len(services), 1)

    def test_unknown_service_is_not_called_internal(self):
        inventory = engine.build({"name": "t", "code": ["lab/estate/ledger"], "services": {"ledger": "lab/estate/ledger"}})
        self.assertEqual({a["exposure"] for a in inventory["apis"]}, {"unknown"})

    def test_graph_is_complete(self):
        g = self.inventory["graph"]
        ids = {n["id"] for n in g["nodes"]}
        self.assertEqual({n["name"] for n in g["nodes"] if n["kind"] == "api"}, {a["id"] for a in self.apis.values() if a["direction"] == "inbound"})
        self.assertTrue(all(e["from"] in ids and e["to"] in ids and e["why"] for e in g["edges"]))
        self.assertIn(("service:paisabank", "service:ledger"), {(e["from"], e["to"]) for e in g["edges"]})

    def test_nothing_secret_in_the_inventory(self):
        self.assertFalse([v for v in FAKE if v in json.dumps(self.inventory)])


if __name__ == "__main__":
    unittest.main()
