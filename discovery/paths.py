import re

VERSION = re.compile(r"^v\d{1,2}(\.\d{1,2})?$")
METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH")


def join(*parts):
    return "/" + "/".join(p.strip("/") for p in parts if p.strip("/"))


def split(path):
    return [s for s in path.split("/") if s]


def is_param(segment):
    return segment.startswith("{") and segment.endswith("}")


def shape(path):
    return "/" + "/".join("{}" if is_param(s) else s for s in split(path))


def family(path):
    return "/" + "/".join("v*" if VERSION.match(s) else "{}" if is_param(s) else s for s in split(path))


def version(path):
    found = [s for s in split(path) if VERSION.match(s)]
    return tuple(int(n) for n in found[0][1:].split(".")) if found else ()
