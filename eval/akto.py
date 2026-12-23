import json
import re

from eval import baseline
from eval.files import read_jsonl


def _key(method, path):
    return method, baseline.normalise(re.sub(r"\b(INTEGER|STRING|UUID|OBJECT_ID)\b", "{}", path))


# both lists come from the same recorded traffic
def compare(found, events, inventory, truth):
    akto = {_key(f["method"], f["url"].split(".local", 1)[1]) for f in found}
    ours = {_key(a["method"], a["path"]) for a in inventory["apis"] if a["direction"] == "inbound"}
    real = {_key(a["method"], a["path"]) for a in truth}
    seen = real & {_key(e["method"], e["path"]) for e in read_jsonl(events) if e["status"] != 404}
    row = lambda have: {"apis": len(have), "right": len(have & seen), "extra": sorted(" ".join(x) for x in have - real), "missed": sorted(" ".join(x) for x in seen - have)}
    return {"in_traffic": len(seen), "in_answer_sheet": len(real), "akto": row(akto), "ours": row(ours)}


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))
