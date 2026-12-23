import ast
import os
import re
import warnings
from pathlib import Path

from discovery.paths import METHODS, join

SKIP_DIRS = {"vendor", "node_modules", "test", "tests", "testdata", ".git", "migrations"}
MAX_BYTES = 2_000_000


def _files(root, suffix):
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder, name)
            if name.endswith(suffix) and not name.endswith("_test.go") and path.stat().st_size <= MAX_BYTES:
                yield path, path.read_text(encoding="utf-8", errors="replace")


def _parse(text):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(text)


def _line(text, position):
    return text.count("\n", 0, position) + 1


def _blank(pattern, text):
    return re.sub(pattern, lambda m: re.sub(r"[^\n]", " ", m[0]), text)


GO_ROUTE = re.compile(r'\b(\w+)\.(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Any|Get|Post|Put|Delete|Patch)\(\s*((?:[\w.]+\s*\+\s*)*)"(?:([A-Z]+)\s+)?(/[^"]*)"')
GO_GROUP = re.compile(r'\b(\w+)\s*:?=\s*(\w+)\.(?:Group|PathPrefix)\(\s*((?:[\w.]+\s*\+\s*)*)"(/[^"]*)"')
GO_TEXT = re.compile(r'\b(\w+)\s*(?:string\s*)?:?=\s*"([^"\n]*)"')
GO_CONSTANT = re.compile(r"\bhttp\.Method([A-Z][a-z]+)\b")
GO_METHODS = re.compile(r"\.\s*Methods\(([^)]*)\)")
GO_CHAIN = re.compile(r"\s*\.\s*\w+\(")
GO_PREFIX = re.compile(r'\.PathPrefix\(\s*(?:[\w.]+\s*\+\s*)*"([^"]+)"\s*\)\.Handler\(')


def _close(text, start):
    depth = 0
    for token in re.compile(r'"(?:[^"\\\n]|\\.)*"|`[^`]*`|[()]').finditer(text, start):
        depth += {"(": 1, ")": -1}.get(token[0], 0)
        if token[0] == ")" and depth == 0:
            return token.end()
    return len(text)


def _statement(text, start):
    end = _close(text, start)
    while GO_CHAIN.match(text, end):
        end = _close(text, end)
    return text[start:end]


def scan_go(root):
    routes, gaps = [], []
    for path, text in _files(root, ".go"):
        text = _blank(r"(?m)^\s*//.*$", text)
        text = _blank(r"(?s)/\*.*?\*/", text)
        text = GO_CONSTANT.sub(lambda m: f'"{m[1].upper()}"', text)
        known = dict(GO_TEXT.findall(text))
        before = lambda parts: "".join(known.get(p.strip(), "") for p in parts.split("+"))
        groups = {}
        for m in GO_GROUP.finditer(text):
            groups[m[1]] = join(groups.get(m[2], ""), before(m[3]), m[4])
        for m in GO_ROUTE.finditer(text):
            plain = m[2] in ("HandleFunc", "Handle")
            if not plain and not re.search(r"\A[^)]*,", text[m.end():m.end() + 200]):
                continue
            chained = GO_METHODS.search(_statement(text, m.start(2) - 1)) if plain else None
            verb = m[4] or (m[2].upper() if not plain and m[2] != "Any" else None)
            methods = [verb] if verb else re.findall(r"[A-Z]+", chained[1]) if chained else ["ANY"]
            route = re.sub(r"\{(\w+)[^/{}]*(?:\{[^{}]*\}[^/{}]*)*\}", r"{\1}", m[5])
            route = join(groups.get(m[1], ""), before(m[3]), re.sub(r"(?<=/)[:*](\w+)", r"{\1}", route))
            routes += [(x, route, path, _line(text, m.start())) for x in methods if x in METHODS or x == "ANY"]
        gaps += [f"{path.as_posix()}:{_line(text, m.start())}: everything under {m[1]}" for m in GO_PREFIX.finditer(text)]
    return routes, gaps


SPRING = re.compile(r"@(Request|Get|Post|Put|Delete|Patch)Mapping\b(?:\s*\(([^)]*)\))?")
SPRING_CLASS = re.compile(r"\b(?:class|interface)\s+\w+")


def scan_spring(root):
    routes = []
    for path, text in _files(root, ".java"):
        text = _blank(r"(?s)/\*.*?\*/", text)
        text = _blank(r"(?m)^\s*//.*$", text)
        body = SPRING_CLASS.search(text)
        if not body:
            continue
        bases = [""]
        for m in SPRING.finditer(text):
            args = re.sub(r'\b(?:produces|consumes|headers|params|name)\s*=\s*(?:\{[^}]*\}|"[^"]*"|[\w.]+)', "", m[2] or "")
            found = re.findall(r'"([^"]*)"', args) or [""]
            if m.start() < body.start():
                bases = found
                continue
            methods = [m[1].upper()] if m[1] != "Request" else re.findall(r"RequestMethod\.([A-Z]+)", m[2] or "") or ["ANY"]
            for base in bases:
                for route in found:
                    clean = re.sub(r"\{(\w+):[^/]*\}", r"{\1}", join(base, route))
                    routes += [(x, clean, path, _line(text, m.start())) for x in methods if x in METHODS or x == "ANY"]
    return routes, []


def _django_path(call):
    if not call.args or not isinstance(call.args[0], ast.Constant) or not isinstance(call.args[0].value, str):
        return None
    raw = call.args[0].value
    if call.func.id == "path":
        return re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", raw)
    raw = re.sub(r"\(\?P<(\w+)>(?:[^()]|\([^()]*\))*\)", r"{\1}", raw)
    return raw.lstrip("^").rstrip("$")


def scan_django(root):
    views, modules, gaps = {}, {}, []
    for path, text in _files(root, ".py"):
        try:
            tree = _parse(text)
        except SyntaxError:
            gaps.append(f"{path.as_posix()}: not valid Python")
            continue
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                verbs = [f.name.upper() for f in node.body if isinstance(f, ast.FunctionDef) and f.name.upper() in METHODS]
                if verbs:
                    views[node.name] = verbs
        if path.name == "urls.py":
            name = ".".join(path.relative_to(root).with_suffix("").parts)
            modules[name] = (path, [c for c in ast.walk(tree) if isinstance(c, ast.Call)
                                    and isinstance(c.func, ast.Name) and c.func.id in ("path", "re_path")])
    entries, included = {}, set()

    def lookup(name):
        return next((m for m in modules if m == name or m.endswith("." + name)), None)

    for name, (path, calls) in modules.items():
        entries[name] = []
        for call in calls:
            route = _django_path(call)
            target = call.args[1] if len(call.args) > 1 else None
            if route is None or target is None:
                continue
            if isinstance(target, ast.Call) and isinstance(target.func, ast.Name) and target.func.id == "include":
                inner = target.args[0].value if target.args and isinstance(target.args[0], ast.Constant) else ""
                found = lookup(inner) if isinstance(inner, str) and inner else None
                included.add(found)
                entries[name].append((route, found, None, path, call.lineno))
            else:
                view = target.func.value if isinstance(target, ast.Call) and isinstance(target.func, ast.Attribute) else target
                last = view.attr if isinstance(view, ast.Attribute) else getattr(view, "id", "")
                entries[name].append((route, None, last, path, call.lineno))
    routes = []

    def expand(name, prefix, seen):
        for route, inner, view, path, line in entries[name]:
            full = join(prefix, route)
            if inner:
                if inner not in seen:
                    expand(inner, full, seen | {inner})
            elif view in views:
                routes.extend((verb, full, path, line) for verb in views[view])
            else:
                gaps.append(f"{path.as_posix()}:{line}: everything under {full}")

    for name in entries:
        if name not in included:
            expand(name, "", {name})
    return routes, gaps


# some frameworks take the routes from the specification and only need the functions
def handlers(root):
    out = {}
    for path, text in _files(root, ".py"):
        try:
            tree = _parse(text)
        except SyntaxError:
            continue
        module = ".".join(path.relative_to(root).with_suffix("").parts)
        out.update({f"{module}.{n.name}": (path, n.lineno) for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))})
    return out


WEB = {"Flask": "url_prefix", "Blueprint": "url_prefix", "FastAPI": "root_path", "APIRouter": "prefix"}


def _name(node):
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _text(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _option(call, name):
    return next((k.value for k in call.keywords if k.arg == name), None)


def scan_flask(root):
    makers, mounts, found, froms = {}, {}, [], {}
    for path, text in _files(root, ".py"):
        try:
            tree = _parse(text)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                froms.update({(path, a.asname or a.name): (node.module.rsplit(".", 1)[-1], a.name) for a in node.names})
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and _name(node.value.func) in WEB:
                prefix = _text(_option(node.value, WEB[_name(node.value.func)]))
                makers.update({(path.stem, _name(t)): prefix or "" for t in node.targets})
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found += [(path, d) for d in node.decorator_list if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)]
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr == "add_url_rule":
                    found.append((path, node))
                elif node.func.attr in ("register_blueprint", "include_router") and node.args:
                    child = node.args[0]
                    module = _name(child.value) if isinstance(child, ast.Attribute) else path.stem
                    prefix = _text(_option(node, "url_prefix") or _option(node, "prefix"))
                    mounts[froms.get((path, _name(child)), (module, _name(child)))] = (prefix, node.func.attr)
    routes = []
    for path, call in found:
        key = froms.get((path, _name(call.func.value)), (path.stem, _name(call.func.value)))
        route = _text(call.args[0]) if call.args else _text(_option(call, "rule") or _option(call, "path"))
        verb = call.func.attr.upper()
        if route is None or key not in makers or verb not in (*METHODS, "ROUTE", "ADD_URL_RULE", "API_ROUTE"):
            continue
        methods = _option(call, "methods")
        verbs = [verb] if verb in METHODS else [x for x in map(_text, methods.elts) if x] if isinstance(methods, (ast.List, ast.Tuple, ast.Set)) else ["GET"]
        prefix, how = mounts.get(key, (None, ""))
        base = join(prefix or "", makers[key]) if how == "include_router" else prefix if prefix is not None else makers[key]
        full = join(base, re.sub(r"<(?:[^<>:]+:)?(\w+)>", r"{\1}", re.sub(r"\{(\w+):\w+\}", r"{\1}", route)))
        routes += [(v.upper(), full, path, call.lineno) for v in verbs if v.upper() in METHODS]
    return routes, []


JS_CALL = re.compile(r"\b(\w+)\s*\.\s*(get|post|put|delete|patch|all|route|use)\(\s*(\[[^\]]*\]|(['\"`])/[^'\"`]*\4)")
JS_MADE = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*(?::[^=]+)?=\s*(?:await\s+)?(?:express\s*\(|(?:express\s*\.\s*)?Router\s*\(|fastify\s*\(|new\s+Router\s*\()")
JS_FROM = re.compile(r"\b(?:const|let|var|import)\s+(?:\*\s+as\s+)?(\w+)\s*(?:=\s*require\(\s*|from\s+)['\"](\.[^'\"]*)['\"]")
JS_CHAIN = re.compile(r"\s*\.\s*(get|post|put|delete|patch|all)\(")


def scan_express(root):
    calls, mounts = [], {}
    for path, text in (x for end in (".js", ".ts", ".mjs", ".cjs") for x in _files(root, end)):
        if "express" not in text and "fastify" not in text and "Router" not in text:
            continue
        text = _blank(r"(?s)/\*.*?\*/", text)
        text = _blank(r"(?m)(?<![:'\"`])//.*$", text)
        text = re.sub(r"require\(\s*['\"](express|fastify)['\"]\s*\)", lambda m: m[1].ljust(len(m[0])), text)
        made = set(JS_MADE.findall(text))
        near = {name: (path.parent / target).resolve() for name, target in JS_FROM.findall(text)}
        for m in JS_CALL.finditer(text):
            paths = re.findall(r"['\"`](/[^'\"`]*)['\"`]", m[3])
            if m[1] not in made or not paths:
                continue
            if m[2] == "use":
                rest = text[m.end():_close(text, m.start(2))]
                for target in re.findall(r"require\(\s*['\"](\.[^'\"]*)['\"]", rest):
                    mounts.setdefault((path.parent / target).resolve(), []).append((path.resolve(), m[1], paths[0]))
                for name in re.findall(r"\b\w+\b", rest):
                    if name in near:
                        mounts.setdefault(near[name], []).append((path.resolve(), m[1], paths[0]))
                    elif name in made and name != m[1]:
                        mounts.setdefault((path.resolve(), name), []).append((path.resolve(), m[1], paths[0]))
                continue
            verbs = [m[2]]
            if m[2] == "route":
                verbs, at = [], _close(text, m.start(2))
                while c := JS_CHAIN.match(text, at):
                    verbs.append(c[1])
                    at = _close(text, c.start())
            calls += [(path, m[1], [v.upper() if v != "all" else "ANY" for v in verbs], p, _line(text, m.start())) for p in paths]

    def above(path, name, depth=0):
        file = path.resolve()
        spots = mounts.get((file, name), [])
        for key in (file, file.with_suffix(""), file.parent if file.stem == "index" else None):
            spots = spots + mounts.get(key, [])
        if not spots or depth > 5:
            return [""]
        return [join(up, prefix) for where, parent, prefix in spots for up in above(where, parent, depth + 1)]
    return [(v, join(base, re.sub(r":(\w+)(?:\([^)]*\))?\??", r"{\1}", route)), path, line)
            for path, name, verbs, route, line in calls for base in above(path, name) for v in verbs], []


def scan(root, base="."):
    if not Path(root).is_dir():
        raise FileNotFoundError(f"code folder not found: {root}")
    evidence, gaps = {}, []
    for scanner in (scan_go, scan_spring, scan_django, scan_flask, scan_express):
        routes, missed = scanner(root)
        gaps += missed
        for method, path, file, line in routes:
            location = f"{Path(os.path.relpath(file, base)).as_posix()}:{line}"
            evidence.setdefault((method, path), {"source": "code", "method": method, "path": path, "location": location})
    return list(evidence.values()), gaps
