import json
from pathlib import Path
from urllib.parse import urlsplit

from discovery.paths import METHODS, join

MAX_DEPTH = 6


class SpecError(ValueError):
    pass


def _load(path):
    text = Path(path).read_text(encoding="utf-8")
    try:
        if Path(path).suffix in (".yaml", ".yml"):
            try:
                import yaml
            except ImportError:
                raise SpecError(f"{path}: install PyYAML to read YAML specs") from None
            spec = yaml.safe_load(text)
        else:
            spec = json.loads(text)
    except SpecError:
        raise
    except Exception as e:
        raise SpecError(f"{path}: cannot be parsed: {e}") from None
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict) or not (spec.get("openapi") or spec.get("swagger")):
        raise SpecError(f"{path}: not an OpenAPI document")
    return spec


def _resolve(spec, node):
    for _ in range(MAX_DEPTH):
        ref = node.get("$ref") if isinstance(node, dict) else None
        if not isinstance(ref, str) or not ref.startswith("#/"):
            break
        node = spec
        for key in ref[2:].split("/"):
            node = node.get(key.replace("~1", "/").replace("~0", "~"), {}) if isinstance(node, dict) else {}
    return node if isinstance(node, dict) else {}


def _fields(spec, schema, prefix="", depth=0):
    schema = _resolve(spec, schema)
    if depth > MAX_DEPTH:
        return set()
    if "items" in schema:
        return _fields(spec, schema["items"], prefix + "[]", depth + 1)
    found = set()
    for part in schema.get("allOf", []) + schema.get("oneOf", []) + schema.get("anyOf", []):
        found |= _fields(spec, part, prefix, depth + 1)
    for name, child in (schema.get("properties") or {}).items():
        path = f"{prefix}.{name}".lstrip(".")
        found |= _fields(spec, child, path, depth + 1) or {path}
    return found


def _content(spec, holder):
    holder = _resolve(spec, holder)
    if "schema" in holder:
        return _fields(spec, holder["schema"])
    found = set()
    for media in (holder.get("content") or {}).values():
        found |= _fields(spec, media.get("schema", {}))
    return found


def _auth(spec, operation):
    needs = operation.get("security", spec.get("security"))
    if not needs or {} in needs:
        return "none"
    schemes = (spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {}
    kind = _resolve(spec, schemes.get(next(iter(needs[0])), {}))
    if kind.get("type") == "apiKey":
        return "api_key"
    return kind.get("scheme", "bearer").lower() if kind.get("type") == "http" else kind.get("type", "bearer")


def scan(path, label=None, retired=False):
    spec = _load(path)
    servers = spec.get("servers") or [{"url": spec.get("basePath", "")}]
    base = urlsplit(servers[0].get("url", "")).path
    out = []
    for route, item in spec["paths"].items():
        for method, op in _resolve(spec, item).items():
            if method.upper() not in METHODS or not isinstance(op, dict):
                continue
            ok = [r for code, r in (op.get("responses") or {}).items() if str(code).startswith("2")]
            out.append({
                "source": "retired_openapi" if retired else "openapi",
                "method": method.upper(),
                "path": join(base, route),
                "location": f"{label or path}#{route}",
                "auth": _auth(spec, op),
                "deprecated": bool(op.get("deprecated")),
                "operation": str(op.get("operationId") or ""),
                "request_fields": sorted(_content(spec, op.get("requestBody") or {})),
                "response_fields": sorted(set().union(*(_content(spec, r) for r in ok))),
            })
    return out
