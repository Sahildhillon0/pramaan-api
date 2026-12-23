import re
import struct

SIZES = {}
for codes, size in (("01 04 07 0a-12 1d 1e 21 27 28 7b-8f b0-cf", 1), ("02 05 08 13 15 16 19 1a 1c 1f 20 22 23 29 2d-3d 44-6d 90-af d0-e2 fe ff", 2),
                    ("03 06 09 14 17 1b 24-26 2a-2c 6e-72 74-78 fc fd", 3), ("fa fb", 4), ("18", 5)):
    for part in codes.split():
        low, _, high = part.partition("-")
        SIZES.update(dict.fromkeys(range(int(low, 16), int(high or low, 16) + 1), size))
VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH"}
BUILDER = "Ljava/lang/StringBuilder;"
MAX_TEXT = 2000


class DexError(ValueError):
    pass


def join(parts):
    return re.sub(r"(\{\})+", "{}", "".join(parts))[:MAX_TEXT]


class Dex:
    def __init__(self, data):
        if data[:4] != b"dex\n" or len(data) < 0x70:
            raise DexError("not an Android code file")
        self.data = data
        head = struct.unpack_from("<20I", data, 0x20)
        self.strings, self.types, self.fields, self.methods, self.classes = head[6:8], head[8:10], head[12:14], head[14:16], head[16:18]
        self.cache = {}

    def uleb(self, at):
        value = shift = 0
        while True:
            b = self.data[at]
            at += 1
            value |= (b & 127) << shift
            if b < 128:
                return value, at
            shift += 7
            if shift > 28:
                raise DexError("bad number")

    def row(self, table, index, form):
        count, start = table
        if index >= count:
            raise DexError("bad index")
        return struct.unpack_from(form, self.data, start + index * struct.calcsize(form))

    def text(self, index):
        if index not in self.cache:
            _, at = self.uleb(self.row(self.strings, index, "<I")[0])
            raw = self.data[at:self.data.index(b"\0", at)]
            self.cache[index] = raw.decode("utf-8", "replace")
        return self.cache[index]

    def type(self, index):
        return self.text(self.row(self.types, index, "<I")[0])

    def method(self, index):
        owner, _, name = self.row(self.methods, index, "<HHI")
        return self.type(owner), self.text(name)

    # yields (class, {method: annotations}, [code offsets], {static field: text})
    def walk(self):
        for i in range(self.classes[0]):
            kind, _, _, _, _, notes, body, static = self.row(self.classes, i, "<8I")
            code, fields = self.body(body) if body else ([], [])
            yield self.type(kind), self.annotations(notes) if notes else {}, code, self.constants(fields, static) if static else {}

    def body(self, at):
        counts = []
        for _ in range(4):
            n, at = self.uleb(at)
            counts.append(n)
        fields, code, index = [], [], 0
        for i in range(counts[0] + counts[1]):
            step, at = self.uleb(at)
            _, at = self.uleb(at)
            index = step if i in (0, counts[0]) else index + step
            if i < counts[0]:
                fields.append(index)
        for i in range(counts[2] + counts[3]):
            _, at = self.uleb(at)
            _, at = self.uleb(at)
            offset, at = self.uleb(at)
            if offset:
                code.append(offset)
        return code, fields

    def constants(self, fields, at):
        count, at = self.uleb(at)
        out = {}
        for field in fields[:count]:
            value, at = self.value(at)
            if isinstance(value, str):
                out[field] = value
        return out

    def value(self, at, depth=0):
        if depth > 8:
            raise DexError("nested too deep")
        kind, extra = self.data[at] & 31, self.data[at] >> 5
        at += 1
        if kind in (0x1c, 0x1d):
            if kind == 0x1d:
                return self.annotation(at, depth + 1)
            count, at = self.uleb(at)
            items = []
            for _ in range(count):
                item, at = self.value(at, depth + 1)
                items.append(item)
            return items, at
        if kind in (0x1e, 0x1f):
            return None, at
        end = at + extra + 1
        number = int.from_bytes(self.data[at:end], "little")
        return (self.text(number) if kind == 0x17 else None), end

    def annotation(self, at, depth=0):
        kind, at = self.uleb(at)
        count, at = self.uleb(at)
        out = {"": self.type(kind)}
        for _ in range(count):
            name, at = self.uleb(at)
            value, at = self.value(at, depth)
            out[self.text(name)] = value
        return out, at

    def annotations(self, at):
        _, fields, methods, _ = struct.unpack_from("<4I", self.data, at)
        out = {}
        for i in range(methods):
            method, items = struct.unpack_from("<2I", self.data, at + 16 + 8 * (fields + i))
            count = struct.unpack_from("<I", self.data, items)[0]
            for offset in struct.unpack_from(f"<{count}I", self.data, items + 4):
                out.setdefault(method, []).append(self.annotation(offset + 1)[0])
        return out

    # follows text through one method: constants, joining and formatting
    def follow(self, at, constants):
        size = struct.unpack_from("<I", self.data, at + 12)[0]
        code = struct.unpack_from(f"<{size}H", self.data, at + 16)
        held, used, found, verbs, result, i = {}, set(), [], [], None, 0
        checked = None
        while i < size:
            op, high = code[i] & 255, code[i] >> 8
            if op == 0:
                if high in (1, 2, 3) and i + 1 < size:
                    n = code[i + 1]
                    wide = {1: n * 2 + 4, 2: n * 4 + 2}.get(high) or ((code[i + 2] | code[i + 3] << 16) * n + 1) // 2 + 4
                    i += wide
                    continue
                i += 1
                continue
            step = SIZES.get(op)
            if not step or i + step > size:
                break
            args = code[i:i + step]
            if op in (0x1a, 0x1b):
                text = self.text(args[1] if op == 0x1a else args[1] | args[2] << 16)
                held[high] = (text, len(found))
                found.append(text)
                if text in VERBS:
                    verbs.append((len(found), text, checked))
            elif op in (0x1f, 0x20):
                checked = self.type(args[1])
                if op == 0x20:
                    held[high & 15] = None
            elif op == 0x22:
                held[high] = [] if self.type(args[1]) == BUILDER else None
            elif op == 0x62:
                held[high] = (constants[args[1]], None) if args[1] in constants else None
            elif op == 0x12:
                held[high & 15] = high >> 4
            elif op == 0x13:
                held[high] = args[1]
            elif op == 0x07:
                held[high & 15] = held.get(high >> 4)
            elif op in (0x08, 0x09):
                held[high if op == 8 else args[1]] = held.get(args[1] if op == 8 else args[2])
            elif op in (0x0a, 0x0b, 0x0c):
                held[high] = result
                result = None
            elif 0x6e <= op <= 0x78 and op != 0x73:
                owner, name = self.method(args[1])
                if op <= 0x72:
                    regs = [args[2] >> 4 * k & 15 for k in range(4)] + [high & 15]
                    regs = regs[:high >> 4]
                else:
                    regs = list(range(args[2], args[2] + high))
                result = self.call(owner, name, regs, held, used, found)
                if name == "setRequestMethod" and isinstance(held.get(regs[-1]), tuple) and held[regs[-1]][0] in VERBS:
                    verbs.append((len(found), held[regs[-1]][0], None))
            elif op in (0x0e, 0x0f, 0x10, 0x11, 0x27, 0x1d, 0x1e) or 0x28 <= op <= 0x2c or 0x32 <= op <= 0x3d or 0x4b <= op <= 0x51 or 0x59 <= op <= 0x5f or 0x67 <= op <= 0x6d:
                pass
            else:
                held[high & 15 if step == 1 or op == 0x23 or 0x52 <= op <= 0x58 else high] = None
            i += step
        return [(n, t) for n, t in enumerate(found) if n not in used and t not in VERBS], verbs

    def call(self, owner, name, regs, held, used, found):
        values = [held.get(r) for r in regs]

        def piece(v):
            if isinstance(v, tuple):
                used.add(v[1])
                return v[0]
            return str(v) if isinstance(v, int) else "{}"

        def done(text):
            found.append(text)
            return text, len(found) - 1

        if owner == BUILDER and values and isinstance(values[0], list):
            if name in ("append", "<init>") and len(values) > 1:
                values[0].append(chr(values[1]) if isinstance(values[1], int) and 32 < values[1] < 127 else piece(values[1]))
            if name == "append":
                return values[0]
            if name == "toString":
                return done(join(values[0]))
        if owner == "Ljava/lang/String;" and name == "concat" and len(values) == 2:
            return done(join(piece(v) for v in values))
        if owner == "Ljava/lang/String;" and name == "format":
            pattern = next((v for v in values if isinstance(v, tuple)), None)
            if pattern:
                return done(join([re.sub(r"%[-\d.$]*[sdx]", "{}", piece(pattern))]))
        return None
