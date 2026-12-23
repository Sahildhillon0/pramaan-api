from discovery.paths import join, split


def _under(path, prefix):
    a, b = split(path), split(prefix)
    return len(a) >= len(b) and all(x == y for x, y in zip(a, b))


# moves between the path a client uses and the path a service sees
class Routes:
    def __init__(self, routes, services):
        self.services = services
        self.all = sorted(routes, key=lambda r: (r["kind"] == "service", r["match"] != "exact", -len(split(r["path"])), r["host"] == "*"))

    def find(self, method, path, host=None, beside=None):
        for r in self.all:
            # an internal rule must not hide a public one for the same service
            if beside and (r["host"], r["inside"], r["kind"] == "service") != (beside["host"], beside["inside"], beside["kind"] == "service"):
                continue
            if r["methods"] and method not in (*r["methods"], "ANY") or host and r["host"] not in ("*", host) and not r["host"].startswith("*."):
                continue
            if split(path) == split(r["path"]) if r["match"] == "exact" else _under(path, r["path"]):
                return r
        return None

    def inward(self, method, path, host=None):
        r = self.find(method, path, host)
        if not r or r["rewrite"] is None:
            return r, path
        return r, r["rewrite"] if r["match"] == "exact" else join(r["rewrite"], *split(path)[len(split(r["path"])):])

    def outward(self, service, method, path):
        out = []
        for r in self.all:
            if r["service"] != service or r["methods"] and method not in (*r["methods"], "ANY"):
                continue
            seen = r["path"] if r["rewrite"] is None else r["rewrite"]
            if split(path) == split(seen) if r["match"] == "exact" else _under(path, seen):
                public = r["path"] if r["match"] == "exact" else join(r["path"], *split(path)[len(split(seen)):])
                if self.find(method, public, beside=r) is r:
                    out.append((public, r))
        return out
