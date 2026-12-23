import unittest

from learner import findings, rules


def event(n, who, method, path, minute, params=(), body=None, response=None, status=200, role="customer"):
    return {"request_id": f"r{n}", "time": f"2026-01-{5 + minute // 1440:02}T{minute // 60 % 24:02}:{minute % 60:02}:00+00:00", "method": method, "path": path, "status": status,
            "source": f"s-{who}", "identity": {"id": who, "role": role, "verified": True}, "path_params": [{"name": "2", "class": "integer", "value": v} for v in params],
            "request_fields": [{"path": k, "values": v} for k, v in (body or {}).items()], "response_bytes": 10,
            "response_fields": [{"path": k, "values": v, "count": len(v), "class": "text"} for k, v in (response or {}).items()]}


def orders(count=30, people=10):
    out = []
    for i in range(count):
        who, order = f"u{i % people}", f"o{i}"
        out.append(event(f"{i}a", who, "POST", "/checkout", i * 10, response={"orderId": [order]}))
        if i % 2:
            out.append(event(f"{i}b", who, "POST", "/coupon", i * 10 + 1, body={"orderId": [order]}))
        out.append(event(f"{i}c", who, "POST", "/orders/{integer}/pay", i * 10 + 2, [order]))
        out.append(event(f"{i}d", who, "POST", "/orders/{integer}/confirm", i * 10 + 3, [order]))
    return out


def decision(n, kind, minute, identity="", source="s1", route="POST /login", action="block", signals=("a",), status=200, **extra):
    return {"request_id": f"d{n}", "time": f"2026-01-05T{9 + minute // 60:02}:{minute % 60:02}:00+00:00", "identity": identity, "source": source, "kind": kind, "route": route, "risk": 0.8, "action": action,
            "owasp": kind, "status": status, "model": "m", "signals": [{"name": s, "weight": 0.6, "strength": 1, "text": f"{s} text"} for s in signals], **extra}


class Rules(unittest.TestCase):
    def test_order_of_steps(self):
        flow = rules.lifecycles(orders(40), ["POST /coupon"])["POST /checkout orderId"]
        self.assertEqual(flow["POST /orders/{}/confirm"]["after"], ["POST /orders/{}/pay"])
        self.assertEqual(flow["POST /orders/{}/pay"]["after"], [])
        self.assertTrue(flow["POST /coupon"]["once"] and flow["POST /coupon"]["approved"])
        self.assertFalse(flow["POST /orders/{}/pay"]["approved"])

    def test_too_little_data_gives_no_rule(self):
        self.assertEqual(rules.lifecycles(orders(10)), {})
        self.assertEqual(rules.lifecycles(orders(40, people=2)), {})

    def test_follow_up(self):
        rows = []
        for i in range(30):
            rows += [event(f"{i}s", f"u{i}", "POST", "/otp/send", i, body={"phone": [f"p{i}"]}), event(f"{i}v", f"u{i}", "POST", "/otp/verify", i + 1, body={"phone": [f"p{i}"], "otp": []})]
        self.assertEqual(rules.follow_ups(rows)["POST /otp/send"]["then"], "POST /otp/verify")

    def test_busiest_normal_hour(self):
        rows = []
        for i in range(30):
            rows += [event(f"{i}f", f"u{i}", "POST", "/login", i * 5, body={"username": [f"n{i}"], "password": []}, status=401)]
            rows += [event(f"{i}g", f"u{i}", "POST", "/login", i * 5 + 1, body={"username": [f"n{i}"], "password": []})] if i % 3 else []
            rows += [event(f"{i}s", f"u{i}", "POST", "/otp/send", i * 5, body={"phone": [f"p{i}"]}), event(f"{i}v", f"u{i}", "POST", "/otp/verify", i * 5 + 1, body={"phone": [f"p{i}"], "otp": []})]
        crowds = rules.crowds(rows, rules.follow_ups(rows))
        self.assertEqual((crowds["tries POST /login"], crowds["started POST /otp/send"]), (4, 0))

    def test_one_customer_does_not_open_a_staff_api(self):
        rows = [event(f"c{i}", f"u{i}", "GET", "/me", i) for i in range(40)] + [event(f"a{i}", "boss", "GET", "/admin", i, role="admin") for i in range(4)]
        rows.append(event("x", "u1", "GET", "/admin", 50))
        self.assertEqual((k := rules.contracts(rows, None, ["admin"])["GET /admin"])["roles"], ["admin"])
        self.assertTrue(k["privileged"])

    def test_contract_shows_conflicts_with_the_specification(self):
        api = {"method": "GET", "path": "/me", "promised_fields": ["name"], "evidence": [{"source": "openapi"}]}
        k = rules.contracts([event(i, f"u{i}", "GET", "/me", i, response={"name": ["n"], "pan": ["x"]}) for i in range(25)], {"apis": [api]}, [])["GET /me"]
        self.assertEqual((k["state"], k["sources"], len(k["conflicts"])), ("active", ["openapi", "traffic"], 1))


class Keys(unittest.TestCase):
    def calls(self, places):
        rows = [event(n, "bank", "GET", "/partner/settlements", n) for n in range(len(places))]
        for e, p in zip(rows, places):
            e |= {"source": p, "client": "job"}
            e["identity"] |= {"kind": "partner", "verified": True}
        return rows

    def test_usual_addresses_are_learned(self):
        rows = self.calls(["a"] * 20 + ["odd"])
        [k] = rules.keys(rows).values()
        self.assertEqual((k["sources"], k["clients"], k["routes"]), (["a"], ["job"], ["GET /partner/settlements"]))

    def test_no_rule_without_fixed_addresses_or_history(self):
        self.assertEqual(rules.keys(self.calls([f"cloud{n}" for n in range(30)])), {})
        self.assertEqual(rules.keys(self.calls(["a"] * 5)), {})

    def test_an_allowed_address_is_learned(self):
        [f] = findings.build([decision(1, "key_misuse", 0, "bank", source="new", action="alert")])
        moved = findings.moved([{**f, "status": "allowed"}])
        [k] = rules.keys(self.calls(["a"] * 20), moved).values()
        self.assertEqual((k["sources"], findings.moved([f])), (["a", "new"], []))


class Incidents(unittest.TestCase):
    def chain(self, rows):
        return findings.incidents(findings.build(rows))

    def test_stuffing_then_theft_is_one_incident(self):
        rows = [decision(1, "credential_stuffing", 0), decision(2, "object_access", 5, "bob", route="GET /accounts/{}", object_type="account", object="a1", id_seen_in="GET /feed posts[].id", id_seen_at="2026-01-05T08:00:00+00:00")]
        [i] = self.chain(rows)
        self.assertEqual([s["route"] for s in i["steps"]], ["GET /feed", "POST /login", "GET /accounts/{}"])
        self.assertEqual(i["owasp"], ["credential_stuffing", "object_access"])

    def test_shared_address_alone_does_not_link_users(self):
        rows = [decision(1, "role_abuse", 0, "ann", route="GET /admin"), decision(2, "heavy_use", 5, "bob", route="GET /export")]
        self.assertEqual(self.chain(rows), [])

    def test_many_accounts_reading_one_record_each_are_one_incident(self):
        read = lambda n, minute: decision(n, "object_access", minute, f"u{n}", source=f"s{n}", route="GET /accounts/{}", object_type="account", object=f"a{n}")
        [i] = self.chain([read(n, 30 * n) for n in range(6)])
        self.assertEqual(len(i["findings"]), 6)
        self.assertIn("6 accounts together", i["title"])
        self.assertEqual(self.chain([read(n, 30 * n) for n in range(3)]), [])

    def test_steps_are_in_the_order_they_began(self):
        read = lambda n, minute, route, action: decision(n, "object_access", minute, "bob", route=route, action=action, signals=("no_ownership",), object_type="x", object=f"o{n}")
        [i] = self.chain([read(1, 0, "GET /contact/{}", "observe"), read(2, 1, "GET /accounts/{}", "alert"), read(3, 2, "GET /contact/{}", "alert")])
        self.assertEqual([(s["route"], s["requests"]) for s in i["steps"]], [("GET /contact/{}", 1), ("GET /accounts/{}", 1)])

    def test_spread_attack_is_one_finding(self):
        found = findings.build([decision(n, "spread_attack", n, source=f"s{n}", action="alert") for n in range(9)])
        self.assertEqual([(f["kind"], f["requests"], f["source"]) for f in found], [("spread_attack", 9, "")])

    def test_release_is_one_finding_and_never_an_incident(self):
        rows = [decision(n, "flow_abuse", n, f"u{n}", route="POST /confirm", action="alert", signals=("step_skipped", "maybe_release") if n > 5 else ("step_skipped",)) for n in range(9)]
        found = findings.build(rows)
        self.assertEqual([f["kind"] for f in found], ["possible_release"])
        self.assertEqual(findings.incidents(found), [])


if __name__ == "__main__":
    unittest.main()
