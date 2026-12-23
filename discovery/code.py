import ast
import os
import re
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


def _line(text, position):
    return text.count("\n", 0, position) + 1


def _blank(pattern, text):
    return re.sub(pattern, lambda m: re.sub(r"[^\n]", " ", m[0]), text)


GO_ROUTE = re.compile(r'\.(HandleFunc|Handle)\(\s*"(?:([A-Z]+)\s+)?(/[^"]*)"')
GO_METHODS = re.compile(r"\.\s*Methods\(([^)]*)\)")
GO_CHAIN = re.compile(r"\s*\.\s*\w+\(")
GO_PREFIX = re.compile(r'\.PathPrefix\(\s*"([^"]+)"\s*\)\.Handler\(')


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
        for m in GO_ROUTE.finditer(text):
            chained = GO_METHODS.search(_statement(text, m.start()))
            methods = [m[2]] if m[2] else re.findall(r"[A-Z]+", chained[1]) if chained else ["ANY"]
            route = re.sub(r"\{(\w+)[^/{}]*(?:\{[^{}]*\}[^/{}]*)*\}", r"{\1}", m[3])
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
            tree = ast.parse(text)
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


def scan(root, base="."):
    if not Path(root).is_dir():
        raise FileNotFoundError(f"code folder not found: {root}")
    evidence, gaps = {}, []
    for scanner in (scan_go, scan_spring, scan_django):
        routes, missed = scanner(root)
        gaps += missed
        for method, path, file, line in routes:
            location = f"{Path(os.path.relpath(file, base)).as_posix()}:{line}"
            evidence.setdefault((method, path), {"source": "code", "method": method, "path": path, "location": location})
    return list(evidence.values()), gaps
