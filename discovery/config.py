import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from discovery.paths import METHODS, join

MAX_BYTES, MAX_NODES = 2_000_000, 200_000
SKIP_DIRS = {"node_modules", ".git", "vendor"}
WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "Rollout", "Job", "CronJob", "Pod"}
ADDRESS = re.compile(r"^(?:[a-z][a-z0-9+]*://)?(?:[^@/\s]*@)?([a-z0-9][a-z0-9.-]*)(?::(\d{1,5}))?(?:/[^\s]*)?$", re.I)
OWNER_KEYS = ("owner", "team", "app.kubernetes.io/part-of")


class ConfigError(ValueError):
    pass


def _loader():
    try:
        import yaml
    except ImportError:
        raise ConfigError("install PyYAML to read YAML files: pip install -r requirements.txt") from None

    class Loader(yaml.SafeLoader):
        pass

    def tag(loader, name, node):
        if isinstance(node, yaml.ScalarNode):
            return {f"!{name}": loader.construct_scalar(node)}
        make = loader.construct_sequence if isinstance(node, yaml.SequenceNode) else loader.construct_mapping
        return {f"!{name}": make(node, deep=True)}
    Loader.add_multi_constructor("!", tag)
    return yaml, Loader


# aliases can make a tiny file expand without end
def _small(node, left):
    left[0] -= 1
    if left[0] < 0:
        raise ConfigError("expands to too much data")
    for child in node.values() if isinstance(node, dict) else node if isinstance(node, list) else ():
        _small(child, left)


def load(path):
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    if Path(path).suffix == ".json":
        docs = [json.loads(text)]
    else:
        yaml, loader = _loader()
        try:
            docs = list(yaml.load_all(text, loader))
        except yaml.YAMLError:
            raise ConfigError("template or invalid YAML") from None
    out = []
    for d in docs:
        _small(d, [MAX_NODES])
        out += d["items"] if isinstance(d, dict) and d.get("kind") == "List" and isinstance(d.get("items"), list) else [d]
    return [d for d in out if isinstance(d, dict)]


def _list(x):
    return x if isinstance(x, list) else [] if x is None else [x]


def _dict(x):
    return x if isinstance(x, dict) else {}


def _walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


def _host(text):
    m = ADDRESS.match(text) if isinstance(text, str) else None
    return m and (m[1].lower(), m[2], "://" in text)


def _verbs(items):
    return [m for m in (str(x).upper() for x in _list(items)) if m in METHODS]


class Estate:
    def __init__(self):
        self.routes, self.services, self.functions, self.gaps, self.links = [], {}, [], [], []
        self.files = 0

    def service(self, name, where=None):
        s = self.services.setdefault(name, {"name": name, "owner": "", "locations": [], "open": False, "deployed": False})
        if where and where not in s["locations"]:
            s["locations"].append(where)
        return s

    def route(self, path, service, where, kind="gateway", match="prefix", methods=(), rewrite=None, host="*", inside=False, auth="unknown"):
        self.routes.append({"kind": kind, "path": "/" + str(path or "/").lstrip("/"), "match": match, "methods": list(methods), "host": host or "*",
                            "service": service, "rewrite": rewrite, "inside": inside, "auth": auth, "location": where})

    def function(self, method, path, service, where, auth="unknown"):
        method = method.upper()
        method = method if method in METHODS else "ANY"
        clean = join(re.sub(r"\{(\w+)\?\}", r"{\1}", path))
        if "+}" in clean or clean == "/$default":
            self.route(clean.partition("/{")[0].replace("/$default", "") or "/", service, where, "serverless", methods=[] if method == "ANY" else [method], auth=auth)
        else:
            self.functions.append({"source": "serverless", "method": method, "path": clean, "location": where, "auth": auth, "service": service})
        self.service(service, where)["deployed"] = True


def _regex_path(text):
    text = text.lstrip("^").rstrip("$")
    head = re.match(r"(?:/[\w.~-]+)*", text)[0]
    return head or "/", text[len(head):]


# only service addresses are read from settings, never passwords
def _settings(out, service, name, value, where):
    found = _host(value)
    if not found:
        return
    host, port, url = found
    if url or port or re.search(r"(_|\b)(host|url|uri|addr|address|service|endpoint|server)$", name, re.I):
        if not re.fullmatch(r"[\d.]+|localhost|true|false", host):
            out.links.append({"from": service, "host": host, "via": name, "location": where})


def _kubernetes(doc, out, where, maps):
    kind, meta, spec = doc.get("kind"), _dict(doc.get("metadata")), _dict(doc.get("spec"))
    name, labels = str(meta.get("name", "")), {**_dict(meta.get("labels")), **_dict(meta.get("annotations"))}
    where = f"{where}#{kind}/{name}"
    owner = next((str(labels[k]) for k in OWNER_KEYS if labels.get(k)), "")
    if kind == "Secret":
        return
    if kind == "ConfigMap":
        maps[name] = {k: v for k, v in _dict(doc.get("data")).items() if _host(v)}
    elif kind == "Service":
        s = out.service(name, where)
        s["owner"] = s["owner"] or owner
        s["selector"] = _dict(spec.get("selector"))
        s["open"] |= spec.get("type") in ("LoadBalancer", "NodePort")
        s["ports"] = [p.get("port") for p in _list(spec.get("ports")) if isinstance(p, dict)]
        if spec.get("type") == "ExternalName":
            out.links.append({"from": name, "host": str(spec.get("externalName", "")).lower(), "via": "ExternalName", "location": where})
    elif kind in WORKLOADS:
        template = _dict(_dict(spec.get("jobTemplate")).get("spec")).get("template") or spec.get("template") or doc
        pod = _dict(_dict(template).get("spec"))
        out.workloads.append({"name": name, "owner": owner, "location": where, "labels": _dict(_dict(_dict(template).get("metadata")).get("labels")),
                              "env": [e for c in _list(pod.get("containers")) for e in _list(_dict(c).get("env")) if isinstance(e, dict)],
                              "maps": [_dict(_dict(e).get("configMapRef")).get("name") for c in _list(pod.get("containers")) for e in _list(_dict(c).get("envFrom"))],
                              "off": spec.get("replicas") == 0})
    elif kind == "Ingress":
        notes = _dict(meta.get("annotations"))
        cls = str(spec.get("ingressClassName") or notes.get("kubernetes.io/ingress.class") or "")
        inside = "internal" in cls or any(v in ("internal", "true") for k, v in notes.items() if k.endswith(("/scheme", "-internal", "/internal")))
        target = next((v for k, v in notes.items() if k.endswith("/rewrite-target")), None)
        auth = "gateway" if any("/auth-" in k for k in notes) else "unknown"
        backend = lambda b: _dict(_dict(b).get("service")).get("name") or _dict(b).get("serviceName") or ""
        if main := backend(spec.get("defaultBackend") or spec.get("backend")):
            out.route("/", main, where, "ingress", inside=inside, auth=auth)
        for rule in _list(spec.get("rules")):
            for p in _list(_dict(_dict(rule).get("http")).get("paths")):
                raw = str(p.get("path") or "/")
                path, rest = _regex_path(raw) if re.search(r"[()*\\|\[]", raw) else (raw, "")
                rewrite = None
                if target:
                    rewrite = re.sub(r"\$\d.*$", "", str(target)) or "/"
                    if "$" not in str(target):
                        rest = ""
                out.route(path, backend(p.get("backend")), where, "ingress", "exact" if p.get("pathType") == "Exact" else "prefix",
                          rewrite=rewrite, host=str(rule.get("host") or "*"), inside=inside, auth=auth)
    elif kind in ("HTTPRoute", "VirtualService"):
        hosts = [str(h) for h in _list(spec.get("hostnames") or spec.get("hosts"))] or ["*"]
        inside = kind == "VirtualService" and _list(spec.get("gateways")) in ([], ["mesh"])
        for rule in _list(spec.get("rules") if kind == "HTTPRoute" else spec.get("http")):
            if kind == "HTTPRoute":
                target = next((str(b.get("name", "")) for b in _list(rule.get("backendRefs"))), "")
                change = next((_dict(_dict(f.get("urlRewrite")).get("path")) for f in _list(rule.get("filters")) if "urlRewrite" in f), {})
                rewrite = change.get("replacePrefixMatch") or change.get("replaceFullPath")
            else:
                target = next((str(_dict(r.get("destination")).get("host", "")) for r in _list(rule.get("route"))), "")
                rewrite = _dict(rule.get("rewrite")).get("uri")
            for m in _list(rule.get("matches") or rule.get("match")) or [{}]:
                uri = _dict(m.get("path") or m.get("uri"))
                if kind == "HTTPRoute":
                    form, value = {"Exact": "exact", "RegularExpression": "regex"}.get(uri.get("type"), "prefix"), uri.get("value")
                else:
                    form = next((k for k in ("exact", "prefix", "regex") if k in uri), "prefix")
                    value = uri.get(form)
                value = str(value or "/")
                if form == "regex":
                    value, form = _regex_path(value)[0], "prefix"
                verb = m.get("method") if isinstance(m.get("method"), str) else _dict(m.get("method")).get("exact")
                for host in hosts:
                    out.route(value, target.split(".")[0], where, "gateway", form, _verbs(verb), rewrite, host, inside)
    elif kind == "ApisixRoute":
        for rule in _list(spec.get("http")):
            match = _dict(rule.get("match"))
            for path in _list(match.get("paths")):
                _star(out, str(path), next((str(b.get("serviceName", "")) for b in _list(rule.get("backends"))), ""), where, _verbs(match.get("methods")), _plugins(rule.get("plugins")))


def _plugins(items):
    if isinstance(items, list):
        items = {p.get("name"): _dict(p.get("config")) for p in items if isinstance(p, dict) and p.get("enable", True)}
    items = _dict(items)
    change = _dict(items.get("proxy-rewrite"))
    pattern = _list(change.get("regex_uri"))
    auth = next((a for k, a in (("key-auth", "api_key"), ("jwt-auth", "bearer"), ("openid-connect", "bearer"), ("basic-auth", "basic")) if k in items), "unknown")
    if len(pattern) == 2:
        return re.sub(r"\$\d.*$", "", str(pattern[1])) or "/", auth
    return change.get("uri"), auth


def _star(out, path, service, where, verbs, plugins):
    rewrite, auth = plugins
    star = path.endswith("*")
    out.route(path.rstrip("*") or "/", service, where, "gateway", "prefix" if star else "exact", verbs, rewrite, auth=auth)


def _apisix(doc, out, where):
    pools = {}
    for u in _list(doc.get("upstreams")):
        nodes = u.get("nodes")
        names = list(nodes) if isinstance(nodes, dict) else [n.get("host", "") for n in _list(nodes)]
        pools[str(u.get("id"))] = str(names[0]).split(":")[0] if names else ""
    shared = {str(s.get("id")): s for s in _list(doc.get("services"))}
    for r in _list(doc.get("routes")):
        r = {**shared.get(str(r.get("service_id")), {}), **r}
        nodes = _dict(r.get("upstream")).get("nodes")
        names = list(nodes) if isinstance(nodes, dict) else [n.get("host", "") for n in _list(nodes)]
        target = str(names[0]).split(":")[0] if names else pools.get(str(r.get("upstream_id")), "")
        for path in _list(r.get("uris") or r.get("uri")):
            _star(out, str(path), target, f"{where}#route/{r.get('id', path)}", _verbs(r.get("methods")), _plugins(r.get("plugins")))


def _kong(doc, out, where):
    for s in _list(doc.get("services")):
        target = (_host(s.get("url") or s.get("host")) or ("",))[0]
        base = urlsplit(str(s.get("url") or "")).path or str(s.get("path") or "")
        for r in _list(s.get("routes")):
            for path in _list(r.get("paths")):
                out.route(str(path).lstrip("~").rstrip("$"), target, f"{where}#route/{r.get('name', path)}", methods=_verbs(r.get("methods")),
                          rewrite=(base or "/") if r.get("strip_path", True) else base or None)


def _envoy(doc, out, where):
    root = _dict(doc.get("static_resources")) or doc
    pools = {}
    for c in _list(root.get("clusters")):
        address = next((n["socket_address"].get("address") for n in _walk(c.get("load_assignment")) if isinstance(n.get("socket_address"), dict)), "")
        pools[c.get("name")] = str(address or c.get("name")).split(".")[0] if not re.fullmatch(r"[\d.]+", str(address)) else str(c.get("name"))
    for listener in _list(root.get("listeners")):
        if listener.get("traffic_direction") == "OUTBOUND":
            continue
        for host in (h for n in _walk(listener) for h in _list(n.get("virtual_hosts"))):
            for r in _list(host.get("routes")):
                m, action = _dict(r.get("match")), _dict(r.get("route"))
                if not action:
                    continue
                form = "exact" if "path" in m else "prefix"
                path = m.get("path") or m.get("prefix") or m.get("path_separated_prefix") or _regex_path(str(_dict(m.get("safe_regex")).get("regex", "/")))[0]
                verbs = [_dict(h.get("string_match")).get("exact") or h.get("exact_match") for h in _list(m.get("headers")) if h.get("name") == ":method"]
                target = action.get("cluster") or next((c.get("name") for c in _list(_dict(action.get("weighted_clusters")).get("clusters"))), "")
                for domain in _list(host.get("domains")) or ["*"]:
                    out.route(path, pools.get(target, target), f"{where}#{listener.get('name', 'listener')}", "gateway", form, _verbs(verbs), action.get("prefix_rewrite"), str(domain).split(":")[0])


NGINX = re.compile(r'\s*(?:#[^\n]*|("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|(?:\$\{\w+\}|[^\s;{}"\'])+|[;{}]))')


def _blocks(tokens):
    out, words = [], []
    for t in tokens:
        if t == ";":
            out.append((words, None))
            words = []
        elif t == "{":
            out.append((words, _blocks(tokens)))
            words = []
        elif t == "}":
            break
        else:
            words.append(t.strip("\"'"))
    return out


def _nginx(text, out, where, values):
    text = re.sub(r"(?s)_by_lua_block\s*\{.*?\n\s*\}\s*\n", ";\n", text)
    fill = lambda s: re.sub(r"\$\{(\w+)\}", lambda m: values.get(m[1], m[0]), s)

    def serve(block, host, outer):
        for words, inner in block:
            if words[:1] == ["location"] and inner is not None and len(words) > 1:
                form = "exact" if words[1] == "=" else "prefix"
                raw = words[-1]
                path = _regex_path(raw)[0] if words[1] in ("~", "~*") else raw
                goal = next((w[1] for w, _ in inner if w[:1] == ["proxy_pass"] and len(w) > 1), None)
                if not goal:
                    serve(inner, host, path)
                    continue
                m = re.match(r"^(?:\$\{\w+\}|\w+)://([^/]+)(/.*)?$", fill(goal))
                name, rest = (m[1].split(":")[0], m[2]) if m else (goal, None)
                unknown = re.fullmatch(r"\$\{?(\w+)\}?", name)
                if unknown:
                    out.gaps.append(f"{where}: {path} goes to {unknown[1]}, which has no value in the files")
                out.route(path, name if not unknown else "", where, "gateway", form, rewrite=rest, host=host)

    def walk(block):
        for words, inner in block:
            if words == ["server"] and inner is not None:
                names = next((w[1:] for w, _ in inner if w[:1] == ["server_name"]), [])
                serve(inner, names[0] if names and names[0] != "_" else "*", "/")
            elif inner is not None:
                walk(inner)
    walk(_blocks(iter([m[1] for m in NGINX.finditer(text) if m[1]])))


def _compose(doc, out, where, maps):
    for name, s in _dict(doc.get("services")).items():
        s, spot = _dict(s), f"{where}#{name}"
        svc = out.service(name, spot)
        svc["open"] |= bool(s.get("ports"))
        svc["deployed"] = True
        env = s.get("environment")
        pairs = env.items() if isinstance(env, dict) else (str(e).partition("=")[::2] for e in _list(env))
        for k, v in pairs:
            v = re.sub(r"\$\{\w+:?-([^}]*)\}", r"\1", str(v))
            _settings(out, name, str(k), v, spot)
            if _host(v):
                maps.setdefault(where, {})[str(k)] = v


def _serverless(doc, out, where):
    service = doc.get("service")
    service = str(service.get("name") if isinstance(service, dict) else service)
    for name, f in _dict(doc.get("functions")).items():
        for event in _list(_dict(f).get("events")):
            for kind in ("http", "httpApi"):
                if kind not in _dict(event):
                    continue
                e = event[kind]
                if isinstance(e, str):
                    method, _, path = e.strip().partition(" ")
                    e = {"method": method if path else "ANY", "path": path or method}
                e = _dict(e)
                auth = "api_key" if e.get("private") else "bearer" if e.get("authorizer") else "none"
                out.function(str(e.get("method", "ANY")), str(e.get("path", "/")).strip(), service, f"{where}#{name}", auth)


def _cloudformation(doc, out, where):
    things = {k: v for k, v in _dict(doc.get("Resources")).items() if isinstance(v, dict)}
    service = Path(where).parent.name
    base = _dict(_dict(_dict(doc.get("Globals")).get("Api")).get("Auth")).get("DefaultAuthorizer")

    def ref(x):
        x = _dict(x)
        return x.get("!Ref") or x.get("Ref") or str(x.get("!GetAtt", "") or _list(x.get("Fn::GetAtt"))[:1]).split(".")[0].strip("[']")

    def full(name):
        props = _dict(_dict(things.get(name)).get("Properties"))
        return "" if not props.get("PathPart") else f"{full(ref(props.get('ParentId')))}/{props['PathPart']}"

    for name, t in things.items():
        props, spot = _dict(t.get("Properties")), f"{where}#{name}"
        if t.get("Type") == "AWS::Serverless::Function":
            for event in _dict(props.get("Events")).values():
                e = _dict(_dict(event).get("Properties"))
                if _dict(event).get("Type") in ("Api", "HttpApi") and e.get("Path"):
                    own = _dict(e.get("Auth"))
                    auth = "none" if own.get("Authorizer") == "NONE" else "api_key" if own.get("ApiKeyRequired") else "bearer" if own.get("Authorizer") or base else "none"
                    out.function(str(e.get("Method", "ANY")), str(e["Path"]), service, spot, auth)
        elif t.get("Type") == "AWS::ApiGatewayV2::Route" and " " in str(props.get("RouteKey", "")):
            method, _, path = props["RouteKey"].partition(" ")
            out.function(method, path, service, spot, "bearer" if props.get("AuthorizerId") else "none")
        elif t.get("Type") == "AWS::ApiGateway::Method" and full(ref(props.get("ResourceId"))):
            auth = "api_key" if props.get("ApiKeyRequired") else "none" if props.get("AuthorizationType", "NONE") == "NONE" else "bearer"
            out.function(str(props.get("HttpMethod", "ANY")), full(ref(props.get("ResourceId"))), service, spot, auth)


def _azure(doc, out, path, where):
    for b in _list(doc.get("bindings")):
        if str(_dict(b).get("type", "")).lower() == "httptrigger":
            route = str(b.get("route") or path.parent.name)
            auth = "none" if str(b.get("authLevel", "function")).lower() == "anonymous" else "api_key"
            for method in _list(b.get("methods")) or ["ANY"]:
                out.function(str(method), "/api/" + re.sub(r"\{(\w+):\w+\}", r"{\1}", route).strip("/"), path.parent.parent.name, where, auth)


def _finish(out, maps):
    for w in out.workloads:
        near = [s for s in out.services.values() if s.get("selector") and s["selector"].items() <= w["labels"].items()]
        s = near[0] if near else out.service(w["name"], w["location"])
        if near and w["location"] not in s["locations"]:
            s["locations"].append(w["location"])
        s["owner"] = s["owner"] or w["owner"]
        s["deployed"] |= not w["off"]
        for e in w["env"]:
            _settings(out, s["name"], str(e.get("name", "")), e.get("value"), w["location"])
        for name in w["maps"]:
            for k, v in maps.get(name, {}).items():
                _settings(out, s["name"], k, v, f"{w['location']} from ConfigMap/{name}")
    for s in list(out.services.values()):
        if s["open"]:
            for other in out.services.values():
                if other is s or s.get("selector") and other.get("selector") == s["selector"]:
                    out.route("/", other["name"], s["locations"][0], "service", host=f"port of {s['name']}")
    for s in out.services.values():
        s.pop("selector", None)
    seen = set()
    for l in out.links:
        short = l["host"].split(".")[0]
        l["to"] = l["host"] if l["host"] in out.services else short if short in out.services and re.fullmatch(r"[\w-]+(\.[\w-]+(\.svc(\.[\w.]+)?)?)?", l["host"]) else None
    out.links = [l for l in sorted(out.links, key=lambda l: (l["from"], l["host"], l["via"], l["location"]))
                 if l["to"] != l["from"] and (k := (l["from"], l["to"] or l["host"])) not in seen and not seen.add(k)]


def files(roots):
    for root in roots:
        root = Path(root)
        if root.is_file():
            yield root
        for folder, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            yield from (Path(folder, n) for n in sorted(names))


def scan(roots):
    out, maps, later = Estate(), {}, []
    out.workloads = []
    for path in files(roots):
        where = path.as_posix()
        nginx = re.search(r"nginx|\.conf(\.template)?$", path.name) and path.suffix != ".sh"
        if not (nginx or path.suffix in (".yaml", ".yml", ".json")):
            continue
        if path.stat().st_size > MAX_BYTES:
            out.gaps.append(f"{where}: too large to read")
            continue
        if nginx and path.suffix not in (".yaml", ".yml", ".json"):
            later.append((path.read_text(encoding="utf-8", errors="replace"), where))
            out.files += 1
            continue
        try:
            docs = load(path)
        except (ConfigError, ValueError, RecursionError) as e:
            if "PyYAML" in str(e):
                raise
            out.gaps.append(f"{where}: {e if isinstance(e, ConfigError) else 'cannot be read'}")
            continue
        out.files += 1
        for doc in docs:
            try:
                if doc.get("kind") and doc.get("apiVersion"):
                    _kubernetes(doc, out, where, maps)
                elif "static_resources" in doc or "virtual_hosts" in doc:
                    _envoy(doc, out, where)
                elif "_format_version" in doc:
                    _kong(doc, out, where)
                elif isinstance(doc.get("routes"), list) and any(k in _dict(doc["routes"][0] if doc["routes"] else {}) for k in ("uri", "uris")):
                    _apisix(doc, out, where)
                elif "Resources" in doc:
                    _cloudformation(doc, out, where)
                elif "functions" in doc and "service" in doc:
                    _serverless(doc, out, where)
                elif "bindings" in doc and path.name == "function.json":
                    _azure(doc, out, path, where)
                elif isinstance(doc.get("services"), dict):
                    _compose(doc, out, where, maps)
            except (AttributeError, TypeError, KeyError, IndexError, ValueError) as e:
                out.gaps.append(f"{where}: unexpected structure ({type(e).__name__})")
    values = {k: v.split("://")[-1].split("/")[0].split(":")[0] for m in maps.values() for k, v in m.items()}
    for text, where in later:
        _nginx(text, out, where, values)
    _finish(out, maps)
    seen = set()
    out.routes = [r for r in out.routes if (k := (r["kind"], r["path"], r["match"], tuple(r["methods"]), r["host"], r["service"], r["rewrite"], r["inside"])) not in seen and not seen.add(k)]
    out.gaps = sorted(set(out.gaps))
    for name in {r["service"] for r in out.routes if r["service"]}:
        out.service(name)
    return out
