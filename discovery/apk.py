import io
import re
import struct
import zipfile
import zlib
from pathlib import Path
from urllib.parse import urlsplit

from discovery.dex import VERBS, Dex, DexError
from discovery.paths import METHODS, VERSION, is_param

MAX_FILE, MAX_TOTAL, MAX_FILES = 64_000_000, 300_000_000, 20_000
LIBRARIES = re.compile(r"^L(androidx?|kotlinx?|javax?|okhttp3|okio|retrofit2|com/(google|android|facebook|squareup))/")
URL = re.compile(r"^(?:https?|wss?)://[^\s\"'<>\\]+$", re.I)
PATH = re.compile(r"^(?:\{\})?/[\w.~{}/-]+(?:\?\S*)?$")
RELATIVE = re.compile(r"^/?[A-Za-z][\w.~-]*(?:/[\w.~{}-]+)*/?(?:\?\S*)?$")
SYSTEM = re.compile(r"^/(data|system|proc|sys|dev|sdcard|storage|etc|vendor|mnt|tmp|android_asset|res|usr|bin)(/|$)")
FILES = re.compile(r"\.(html?|js|css|png|jpe?g|gif|svg|ico|webp|ttf|woff2?|xml|dex|so|apk|proto|properties)$", re.I)
IN_TEXT = re.compile(r"https?://[^\s\"'`<>\\)]+|(?<=[\"'`])/[\w.~{}$/-]+(?=[\"'`?])", re.I)
CLASSES = [("integer", re.compile(r"\d+")), ("uuid", re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")),
           ("token", re.compile(r"(?=.*\d)[A-Za-z0-9_-]{20,}|[0-9a-fA-F]{16,}"))]


class ApkError(ValueError):
    pass


# an app can hold keys and test data, so only plain path words are kept
def clean(segment):
    if segment in ("{}", "%s") or re.fullmatch(r"\$?\{\w*\}", segment):
        name = re.sub(r"\W", "", segment)
        return f"{{{name or 'value'}}}" if segment != "%s" else "{value}"
    for name, shape in CLASSES:
        if shape.fullmatch(segment):
            return f"{{{name}}}"
    if re.fullmatch(r"[A-Za-z.][\w.-]{0,39}", segment) and not re.search(r"\d{5}", segment):
        return segment
    return "{value}"


def parse(text):
    if URL.match(text):
        try:
            url = urlsplit(text)
            host, path = url.hostname or "", url.path
        except ValueError:
            return None
        host = "" if "{" in host or not re.fullmatch(r"[a-z0-9.-]+", host) else host
    elif PATH.match(text) and not SYSTEM.match(text):
        host, path = "", text.removeprefix("{}").partition("?")[0]
    else:
        return None
    segments = [clean(s) for s in path.split("/") if s]
    if not segments or FILES.search(segments[-1]):
        return None
    return host, segments


def fixed(segments):
    return [s for s in segments if not is_param(s) and not VERSION.match(s)]


def _open(data, name):
    try:
        apk = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ApkError(f"{name}: not an app package") from None
    items = apk.infolist()
    if len(items) > MAX_FILES or sum(i.file_size for i in items) > MAX_TOTAL:
        raise ApkError(f"{name}: too large to read safely")
    return apk, items


# bundles such as .apks and .xapk hold one app per device type
def _parts(data, name, depth=0):
    apk, items = _open(data, name)
    for i in items:
        kind = "app" if i.filename.endswith(".apk") and depth == 0 else "code" if re.fullmatch(r"(?:.*/)?classes\d*\.dex", i.filename) else \
            "text" if re.match(r"(assets|res/raw)/", i.filename) and re.search(r"\.(js|json|bundle|txt|properties|xml|html)$", i.filename) else None
        if not kind:
            continue
        if i.file_size > MAX_FILE or i.flag_bits & 1:
            yield "gap", i.filename, "too large or locked"
            continue
        try:
            inside = apk.read(i)
        except (zipfile.BadZipFile, zlib.error, NotImplementedError, EOFError):
            yield "gap", i.filename, "damaged"
            continue
        if kind == "app":
            yield from _parts(inside, name, 1)
        else:
            yield kind, i.filename, inside


def _code(data):
    dex = Dex(data)
    notes, texts, verbs = [], [], {}
    for cls, annotations, code, constants in dex.walk():
        for method in annotations.values():
            for a in method:
                verb = a.get("method") if a.get("method") in METHODS else None
                path = a.get("path") if verb else a.get("value")
                if isinstance(path, str) and RELATIVE.match(re.sub(r"\{\w+\}", "{}", path)):
                    notes.append((cls, a[""], verb, path))
        for at in code:
            found, used = dex.follow(at, constants)
            for _, verb, checked in used:
                if checked:
                    verbs.setdefault(checked, set()).add(verb)
            if not LIBRARIES.match(cls):
                order = [n for n, t in found if parse(t)]
                for n, text in found:
                    after = min((m for m in order if m > n), default=len(found) + 1)
                    texts.append((cls, next((v for m, v, _ in used if n < m <= after), None), text))
    return notes, texts, verbs


def scan(path, hosts=()):
    name = Path(path).name
    found, gaps, outside = {}, [], {}

    def keep(verb, host, segments, where):
        words = fixed(segments)
        if host and hosts and host not in hosts:
            outside.setdefault((verb or "ANY", host, "/" + "/".join(segments)), where)
        elif not words:
            if host or segments and not is_param(segments[0]):
                gaps.append(f"{name}: a path under /{'/'.join(s for s in segments if not is_param(s))} is only built while the app runs ({where})")
        elif host or len(segments) > 1:
            found.setdefault((verb or "ANY", "/" + "/".join(segments)), (where, host))

    for kind, inside, data in _parts(Path(path).read_bytes(), name):
        if kind == "gap":
            gaps.append(f"{name}: {inside} was not read, {data}")
            continue
        if kind == "text":
            for m in IN_TEXT.finditer(data.decode("utf-8", "replace")):
                if got := parse(m[0]):
                    keep(None, *got, inside)
            continue
        try:
            notes, texts, verbs = _code(data)
        except (DexError, IndexError, ValueError, ArithmeticError, struct.error) as e:
            gaps.append(f"{name}: {inside} cannot be read ({type(e).__name__})")
            continue
        for cls, note, verb, route in notes:
            last = note.rsplit("/", 1)[-1].rstrip(";")
            known = verbs.get(note, set())
            verb = verb or (last if last in VERBS else next(iter(known)) if len(known) == 1 else None)
            route = re.sub(r"\{(\w+)\}", r"{\1}", route.partition("?")[0])
            if verb or len(route.strip("/").split("/")) > 1:
                keep(verb, "", [s if is_param(s) else clean(s) for s in route.split("/") if s], f"{inside} {cls[1:-1]}")
        for cls, verb, text in texts:
            if got := parse(text):
                keep(verb, *got, f"{inside} {cls[1:-1]}")
    known = {p for v, p in found if v != "ANY"}
    evidence = [{"source": "apk", "method": verb, "path": path, "location": f"{name}!{where}", "host": host or None, "app": name}
                for (verb, path), (where, host) in sorted(found.items()) if verb != "ANY" or path not in known]
    calls = [{"source": "apk", "method": verb, "host": host, "path": path, "location": f"{name}!{where}", "app": name} for (verb, host, path), where in sorted(outside.items())]
    return evidence, calls, sorted(set(gaps))
