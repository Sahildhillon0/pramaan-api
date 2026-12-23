import json
import tempfile
import unittest
from pathlib import Path

from discovery.store import Store
from eval.files import write_jsonl
from learner import findings, model, names
from learner.live import Live


def event(n, who, method, path, params=(), response=None, minute=0, role="customer", body=None, status=200, verified=True):
    return {"request_id": f"r{n}", "time": f"2026-01-05T{9 + minute // 60:02}:{minute % 60:02}:00+00:00", "method": method, "path": path, "status": status,
            "source": f"s-{who}", "response_bytes": 10, "identity": {"id": who, "role": role, "verified": verified}, "path_params": [{"name": i, "class": "integer", "value": v} for i, v in params],
            "request_fields": [{"path": k, "values": v} for k, v in (body or {}).items()],
            "response_fields": [{"path": k, "values": v, "count": len(v), "class": "text"} for k, v in (response or {}).items()]}


def normal(people=8):
    rows = []
    for i in range(people):
        who, acc = f"u{i}", f"a{i}"
        rows += [event(f"{i}a", who, "GET", "/v2/me/accounts", response={"accounts[].id": [acc]}, minute=i),
                 event(f"{i}b", who, "GET", "/v2/feed", response={"posts[].accountId": ["a1", "a2"]}, minute=i),
                 event(f"{i}c", who, "GET", "/v2/accounts/{integer}", [("3", acc)], {"id": [acc]}, minute=i + 1)]
    return rows


def decision(n, action, minute, object_id="a1", risk=0.7, status=200, who="bad"):
    return {"request_id": f"d{n}", "time": f"2026-01-0{5 + minute // 1440}T{minute // 60 % 24:02}:{minute % 60:02}:00+00:00", "identity": who, "source": "s", "kind": "object_access", "route": "GET /v2/accounts/{}", "object_type": "account",
            "object": object_id, "risk": risk, "action": action, "applied": "observe", "owasp": "API1", "status": status, "model": "m",
            "signals": [{"name": "no_ownership", "weight": 0.3, "strength": 1, "text": "none"}]}


class Learning(unittest.TestCase):
    def test_names_match_go(self):
        cases = json.loads(Path("guard/names.json").read_text(encoding="utf-8"))
        for path, want in cases["families"]:
            self.assertEqual(names.family(path), want)
        for path, field, want in cases["nouns"]:
            self.assertEqual(names.field_noun(path, field), want)

    def test_own_list_gives_ownership_and_feed_does_not(self):
        m = model.build(normal())
        self.assertEqual(m["fields"]["GET /v2/me/accounts accounts[].id"], "self")
        self.assertEqual(m["fields"]["GET /v2/feed posts[].accountId"], "shared")
        self.assertEqual({(e["identity"], e["object"]) for e in m["edges"]}, {(f"u{i}", f"a{i}") for i in range(8)})
        self.assertEqual(m["slots"]["GET /v*/accounts/{} p1"], {"identities": 8, "privacy": 1.0})

    def test_attack_in_training_teaches_nothing(self):
        rows = normal() + [event(f"x{n}", "u7", "GET", "/v2/accounts/{integer}", [("3", "a1")], {"id": ["a1"], "customerId": ["c1"]}, minute=n * 5) for n in range(100)]
        m = model.build(rows)
        self.assertEqual({e["object"] for e in m["edges"] if e["identity"] == "u7"}, {"a7"})

    def test_unverified_failed_and_suspicious_rows_are_ignored(self):
        rows = normal()
        late = [event("f", "u1", "GET", "/v2/me/accounts", response={"accounts[].id": ["z1"]}, status=500),
                event("v", "u1", "GET", "/v2/me/accounts", response={"accounts[].id": ["z2"]}, verified=False),
                event("s", "u1", "GET", "/v2/me/accounts", response={"accounts[].id": ["z3"]})]
        m = model.build(rows + late, decisions=[{"request_id": "rs", "risk": 0.5}])
        self.assertFalse({"z1", "z2", "z3"} & {e["object"] for e in m["edges"]})

    def test_too_few_people_is_not_enough_to_judge_a_field(self):
        self.assertEqual(model.build(normal(4))["fields"], {})

    def test_parameters_are_linked_to_the_field_they_came_from(self):
        rows = normal()
        for i in range(8):
            rows.append(event(f"{i}t", f"u{i}", "POST", "/v2/transfers", body={"from": [f"a{i}"]}, minute=30))
        m = model.build(rows)
        self.assertEqual(m["aliases"], {"from": "account"})
        self.assertIn(("GET /v2/accounts/{} p1", "account"), {(b["parameter"], b["type"]) for b in m["bindings"]})

    def test_apis_without_owner_data_are_listed(self):
        apis = [{"method": "GET", "path": p, "label": "active", "sensitive_types": [], "evidence": []} for p in ("/v2/accounts/{integer}", "/v1/customers/{integer}", "/check/{integer}", "/v2/feed")]
        build = lambda **k: model.build(normal(), {"apis": apis}, outbound=[event("o", "x", "GET", "/check/{integer}") | {"direction": "outbound", "host": "kyc"}], **k)
        self.assertEqual(build()["no_owner_data"], ["GET /v1/customers/{}"])
        marked = build(private=["GET /v1/customers/{}"])
        self.assertEqual((marked["no_owner_data"], marked["slots"]["GET /v*/customers/{} p1"]["privacy"]), ([], 0.95))

    def test_staff_need_two_people(self):
        def staff(n, role):
            return [event(f"s{role}{n}{i}", f"{role}{n}", "GET", "/v2/support/{integer}", [("3", f"a{i}")], role=role) for i in range(6)]
        rows = staff(1, "support") + staff(2, "support") + staff(1, "admin") + staff(1, "customer") + staff(2, "customer")
        self.assertEqual(model.build(rows, staff_roles=["support", "admin"])["staff"], {"support GET /v*/support/{} p1": 6})


class Findings(unittest.TestCase):
    def test_grouping(self):
        rows = [decision(1, "alert", 0), decision(2, "block", 1, "a2", 0.9), decision(3, "alert", 3000, "a3"), decision(4, "alert", 0, who="other"), decision(5, "observe", 2)]
        found = findings.build(rows)
        self.assertEqual(sorted(f["requests"] for f in found), [1, 1, 2])
        [big] = [f for f in found if f["requests"] == 2]
        self.assertEqual((big["level"], big["before_block"], big["records"]), ("block", 1, [["account", "a1"], ["account", "a2"]]))

    def test_allowed_finding_becomes_granted_access(self):
        [f] = findings.build([decision(1, "alert", 0)])
        self.assertEqual(findings.grants([f]), [])
        given = findings.grants([{**f, "status": "allowed"}])
        edges = model.build(normal(), grants=given)["edges"]
        self.assertIn(("bad", "a1", "GRANTED"), {(e["identity"], e["object"], e["kind"]) for e in edges})

    def test_live_file_and_reviews(self):
        with tempfile.TemporaryDirectory() as folder:
            store, path = Store(Path(folder) / "i.db"), Path(folder) / "d.jsonl"
            live = Live(path, store)
            self.assertEqual(live.findings(), {"findings": [], "incidents": [], "decisions": 0})
            write_jsonl(path, [decision(1, "alert", 0), decision(2, "observe", 1)])
            [f] = live.findings()["findings"]
            store.review(f["id"], "dismissed", "known")
            self.assertEqual(live.findings()["findings"][0]["status"], "dismissed")
            with open(path, "a", encoding="utf-8") as out:
                out.write('{"half')
            self.assertEqual(live.findings()["decisions"], 2)
            self.assertEqual([d["request_id"] for d in live.search({"action": "observe"})], ["d2"])


if __name__ == "__main__":
    unittest.main()
