import json
import tempfile
import unittest
from pathlib import Path

from eval import baseline, leakscan, metrics
from privacy.pseudonym import pseudonym

ROOT = Path(__file__).resolve().parents[2]


def event(n, **extra):
    return {"request_id": f"r{n}", "time": f"2026-01-05T10:00:{n:02d}Z", "method": "GET", "path": "/v2/a/{integer}",
            "identity": {"id": "u"}, "source": "s", "status": 200, **extra}


def label(n, scenario, kind, malicious=False, leaked=False):
    return {"request_id": f"r{n}", "scenario": scenario, "kind": kind, "malicious": malicious, "leaked": leaked}


class PseudonymTest(unittest.TestCase):
    def test_shared_vectors(self):
        data = json.loads((ROOT / "privacy/vectors.json").read_text(encoding="utf-8"))
        self.assertTrue(data["vectors"])
        for v in data["vectors"]:
            got = pseudonym(data["version"], bytes.fromhex(data["test_key_hex"]), v["domain"], v["value"])
            self.assertEqual(got, v["expected"])


class DetectionTest(unittest.TestCase):
    def setUp(self):
        self.events = [event(n) for n in range(6)]
        self.labels = [label(0, "bola", "attack")] + [label(n, "bola", "attack", True, True) for n in (1, 2, 3)] + \
                      [label(n, "support", "twin") for n in (4, 5)]

    def score(self, actions):
        return metrics.score_detection(self.events, self.labels,
                                       [{"request_id": f"r{n}", "action": a} for n, a in enumerate(actions)])

    def test_perfect_detector(self):
        r = self.score(["observe", "alert", "rate_limit", "block", "observe", "observe"])
        self.assertEqual((r["detection_recall"], r["benign_disruption_rate"]), (1.0, 0.0))
        self.assertEqual(r["attacks"]["bola"]["seconds_to_alert"], 0.0)
        self.assertEqual(r["attacks"]["bola"]["records_read_before_block"], 2)

    def test_silent_detector(self):
        r = self.score(["observe"] * 6)
        self.assertEqual(r["detection_recall"], 0.0)
        self.assertEqual(r["attacks"]["bola"]["records_read_before_block"], 3)

    def test_blocking_everyone_is_penalised(self):
        r = self.score(["block"] * 6)
        self.assertEqual((r["detection_recall"], r["benign_disruption_rate"]), (1.0, 1.0))
        self.assertEqual(r["twins"]["support"]["disrupted"], 2)

    def test_acting_only_on_harmless_requests_is_not_detection(self):
        self.assertEqual(self.score(["block"] + ["observe"] * 5)["detection_recall"], 0.0)

    def test_missing_decisions_lower_coverage(self):
        self.assertEqual(self.score(["observe"] * 3)["decision_coverage"], 0.5)

    def test_mismatched_files_are_rejected(self):
        with self.assertRaises(ValueError):
            metrics.score_detection(self.events[:5], self.labels, [])


class DiscoveryTest(unittest.TestCase):
    def test_recall_and_precision(self):
        answers = [{"method": "GET", "path": "/a/{id}", "label": "shadow"}, {"method": "GET", "path": "/b", "label": "shadow"},
                   {"method": "GET", "path": "/v1/c", "label": "zombie"}]
        inventory = [{"method": "GET", "path": "/a/{integer}", "label": "shadow"}, {"method": "GET", "path": "/v1/c", "label": "shadow"}]
        r = metrics.score_discovery(answers, inventory)
        self.assertEqual((r["shadow"]["recall"], r["shadow"]["precision"]), (0.5, 0.5))
        self.assertEqual((r["zombie"]["recall"], r["zombie"]["precision"]), (0.0, None))
        self.assertEqual(r["shadow"]["missed"], ["GET /b"])


class BaselineTest(unittest.TestCase):
    def test_rate_limit(self):
        actions = [d["action"] for d in baseline.decide([event(n) for n in range(30)])]
        self.assertEqual(actions, ["observe"] * 20 + ["rate_limit"] * 10)


class LeakScanTest(unittest.TestCase):
    def test_random_ids_and_times_are_not_leaks(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.jsonl"
            safe = '{"request_id":"bd8da9e2-b9be-4c11-b8c9-b082774019df","time":"2026-01-03T17:22:59.774019568Z"}'
            path.write_text(safe, encoding="utf-8")
            self.assertEqual(leakscan.scan(folder, {"774019": "otp"}), [])
            path.write_text(safe + '{"code":"774019"}', encoding="utf-8")
            self.assertEqual(len(leakscan.scan(folder, {"774019": "otp"})), 1)

    def test_finds_disguised_values_and_ignores_pseudonyms(self):
        value, key = "500100001001", bytes(range(32))
        with tempfile.TemporaryDirectory() as d:
            private, out = Path(d, "private"), Path(d, "out")
            private.mkdir(), out.mkdir()
            (private / "planted-dev.json").write_text(json.dumps({"account": [value]}))
            (private / "hmac.key").write_text(key.hex())
            needles = leakscan.load_needles(private, "dev")
            target = out / "log.txt"
            target.write_text(pseudonym("k1", key, "obj", value))
            self.assertEqual(leakscan.scan(out, needles), [])
            for form, text in leakscan.forms(value):
                target.write_text(f"before {text} after")
                self.assertTrue(leakscan.scan(out, needles), form)
            for text in (key.hex(), "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.c2ln"):
                target.write_text(text)
                self.assertTrue(leakscan.scan(out, needles))


if __name__ == "__main__":
    unittest.main()
