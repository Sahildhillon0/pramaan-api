import base64
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import quote

JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


# random digits in a timestamp or request id can equal a planted OTP
STAMP = re.compile(r'"request_id": ?"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"|"\d{4}-\d\d-\d\dt\d\d:\d\d:\d\d(\.\d{1,9})?(z|[+-]\d\d:\d\d)"')


def forms(value):
    raw = value.encode()
    yield "raw", value
    yield "url-encoded", quote(value, safe="")
    yield "base64", base64.b64encode(raw).decode().rstrip("=")
    yield "base64url", base64.urlsafe_b64encode(raw).decode().rstrip("=")
    yield "hex", raw.hex()
    for name in ("md5", "sha1", "sha256"):
        yield f"plain {name}", hashlib.new(name, raw).hexdigest()


def load_needles(private_dir, traffic_set):
    private_dir = Path(private_dir)
    planted = json.loads((private_dir / f"planted-{traffic_set}.json").read_text(encoding="utf-8"))
    needles = {}
    for kind, values in planted.items():
        for value in values:
            for form, text in forms(value):
                needles.setdefault(text.lower(), f"{kind} ({form})")
    key = (private_dir / "hmac.key").read_text(encoding="utf-8").strip()
    needles[key.lower()] = "pseudonym key (hex)"
    needles[base64.b64encode(bytes.fromhex(key)).decode().rstrip("=").lower()] = "pseudonym key (base64)"
    return needles


def one_pattern(words):
    # shared prefixes are tested once, much faster than a flat list
    tree = {}
    for w in words:
        node = tree
        for c in w:
            node = node.setdefault(c, {})
        node[""] = {}

    def build(node):
        tail = ""
        while len(node) == 1 and "" not in node:
            [(c, node)] = node.items()
            tail += re.escape(c)
        options = [re.escape(c) + build(n) for c, n in node.items() if c]
        if not options:
            return tail
        return f"{tail}(?:{'|'.join(options)}){'?' if '' in node else ''}"

    return re.compile(build(tree))


def scan(root, needles):
    pattern = one_pattern(needles)
    found = []
    files = [p for p in sorted(Path(root).rglob("*")) if p.is_file()]
    if not files:
        raise ValueError(f"nothing to scan in {root}")
    for path in files:
        with open(path, encoding="utf-8", errors="replace") as f:
            for number, line in enumerate(f, 1):
                kinds = {needles[m] for m in pattern.findall(STAMP.sub('""', line.lower()))}
                if JWT.search(line):
                    kinds.add("access token")
                found += [(str(path), number, kind) for kind in sorted(kinds)]
    return found
