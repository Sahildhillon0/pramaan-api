import json
import tempfile
import unittest
from pathlib import Path

from eval import akto


class Compare(unittest.TestCase):
    def test_both_lists_are_judged_alike(self):
        found = [{"method": "GET", "url": "http://a.local/v1/accounts/INTEGER"}, {"method": "GET", "url": "http://a.local/made/up"}]
        events = [{"method": "GET", "path": "/v1/accounts/{integer}", "status": 200}, {"method": "GET", "path": "/v1/me", "status": 200}, {"method": "GET", "path": "/v1/gone", "status": 404}]
        ours = {"apis": [{"method": "GET", "path": p, "direction": "inbound"} for p in ("/v1/accounts/{accountId}", "/v1/me")]}
        truth = [{"method": "GET", "path": p} for p in ("/v1/accounts/{id}", "/v1/me", "/v1/gone")]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.jsonl"
            path.write_text("\n".join(map(json.dumps, events)), encoding="utf-8")
            r = akto.compare(found, path, ours, truth)
        self.assertEqual((r["in_traffic"], r["akto"]["right"], r["akto"]["extra"], r["akto"]["missed"]), (2, 1, ["GET /made/up"], ["GET /v1/me"]))
        self.assertEqual((r["ours"]["right"], r["ours"]["extra"], r["ours"]["missed"]), (2, [], []))


if __name__ == "__main__":
    unittest.main()
