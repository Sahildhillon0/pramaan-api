import re

VERSION = re.compile(r"^v\d{1,2}(\.\d{1,2})?$")
SUFFIX = re.compile(r"[_-]?(ids?|no|num|number|uuid)$", re.I)


def is_param(s):
    return s.startswith("{")


def _rewrite(path, family):
    out = []
    for s in path.split("/"):
        if s:
            out.append("{}" if is_param(s) else "v*" if family and VERSION.match(s) else s)
    return "/" + "/".join(out)


def shape(path):
    return _rewrite(path, False)


def family(path):
    return _rewrite(path, True)


def singular(s):
    s = s.lower()
    if s.endswith("ies") and len(s) > 4:
        return s[:-3] + "y"
    if s.endswith("s") and not s.endswith("ss") and len(s) > 3:
        return s[:-1]
    return s


def route_noun(path, before=None):
    for s in reversed(path.split("/")[:before]):
        if s and not is_param(s) and not VERSION.match(s):
            return singular(s)
    return "object"


def field_noun(path, field):
    for part in reversed(field.replace("[]", "").split(".")):
        bare = SUFFIX.sub("", part).strip("_-")
        if bare:
            return singular(bare)
    return route_noun(path)
