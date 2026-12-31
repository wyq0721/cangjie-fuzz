"""Minimal FlatBuffers codec driven by a .fbs file: decode to plain Python values, edit, encode again.

table -> dict (absent fields are left out), struct -> dict, vector -> list, string -> str, scalar -> number,
union -> {"type": member index, "v": value}. The encoder writes children after parents, so any tree gives a file
that passes the FlatBuffers verifier. That is the point: the mutated files get past it and into the loader.
"""
import re, struct

SCALAR = {"bool": "?", "int8": "b", "uint8": "B", "int16": "h", "uint16": "H", "int32": "i", "uint32": "I", "int64": "q",
          "uint64": "Q", "float32": "f", "float64": "d"}


class Schema:
    def __init__(self, text):
        text = re.sub(r"//[^\n]*", "", text)
        self.enums, self.structs, self.tables, self.unions = {}, {}, {}, {}
        for kind, name, base, body in re.findall(r"\b(enum|struct|table|union)\s+(\w+)\s*(?::\s*(\w+))?\s*\{(.*?)\}", text, re.S):
            if kind == "enum":
                self.enums[name] = (base, [x.split("=")[0].strip() for x in body.split(",") if x.strip()])
            elif kind == "union":
                members = [x.strip().split(":") for x in body.split(",") if x.strip()]
                self.unions[name] = [(None, None)] + [(m[0].strip(), m[-1].strip()) for m in members]
            else:
                fields = [(n, t.replace(" ", "")) for n, t in re.findall(r"(\w+)\s*:\s*(\[?\s*\w+\s*\]?)", body)]
                (self.structs if kind == "struct" else self.tables)[name] = fields
        self.root = re.search(r"root_type\s+(\w+)", text)[1]
        self.ident = re.search(r'file_identifier\s+"(\w{4})"', text)[1].encode()
        self.slots = {}
        for t, fields in self.tables.items():
            i, out = 0, []
            for n, ty in fields:
                i += ty.strip("[]") in self.unions  # the hidden type field comes first
                out.append((n, ty, i))
                i += 1
            self.slots[t] = out

    def fmt(self, t):
        return SCALAR.get(self.enums[t][0] if t in self.enums else t)

    def layout(self, name):
        """[(field, offset, type)], size, alignment of a struct."""
        off, align, out = 0, 1, []
        for n, t in self.structs[name]:
            s, a = self.size(t)
            off = (off + a - 1) // a * a
            out.append((n, off, t))
            off, align = off + s, max(align, a)
        return out, (off + align - 1) // align * align, align

    def size(self, t):
        if t in self.structs:
            _, s, a = self.layout(t)
            return s, a
        n = struct.calcsize("<" + self.fmt(t)) if self.fmt(t) else 4
        return n, n

    # ---- decode
    def decode(self, b):
        return self._table(b, struct.unpack_from("<I", b, 0)[0], self.root)

    def _off(self, b, p):
        return p + struct.unpack_from("<I", b, p)[0]

    def _value(self, b, p, t):
        """Value whose inline part is at p."""
        if self.fmt(t):
            return struct.unpack_from("<" + self.fmt(t), b, p)[0]
        if t in self.structs:
            return {n: self._value(b, p + o, ft) for n, o, ft in self.layout(t)[0]}
        return self._ref(b, self._off(b, p), t)

    def _ref(self, b, q, t):
        """Value stored out of line at q."""
        if t == "string":
            n = struct.unpack_from("<I", b, q)[0]
            return b[q + 4:q + 4 + n].decode("utf-8", "surrogateescape")
        if t[0] == "[":
            e, n = t[1:-1], struct.unpack_from("<I", b, q)[0]
            return [self._value(b, q + 4 + i * self.size(e)[0], e) for i in range(n)]
        if t in self.structs:
            return self._value(b, q, t)
        return self._table(b, q, t)

    def _table(self, b, p, name):
        vt = p - struct.unpack_from("<i", b, p)[0]
        n = struct.unpack_from("<H", b, vt)[0]
        slot = lambda i: struct.unpack_from("<H", b, vt + 4 + 2 * i)[0] if 4 + 2 * i < n else 0
        out = {}
        for f, t, i in self.slots[name]:
            o = slot(i)
            if not o:
                continue
            if t in self.unions:
                k = b[p + slot(i - 1)] if slot(i - 1) else 0
                if k:
                    out[f] = {"type": k, "v": self._ref(b, self._off(b, p + o), self.unions[t][k][1])}
            elif t.strip("[]") in self.unions:
                ks = self._ref(b, self._off(b, p + slot(i - 1)), "[uint8]")
                q = self._off(b, p + o)
                out[f] = [{"type": k, "v": self._ref(b, self._off(b, q + 4 + 4 * j), self.unions[t[1:-1]][k][1])} for j, k in enumerate(ks)]
            else:
                out[f] = self._value(b, p + o, t)
        return out

    # ---- encode
    def encode(self, tree):
        b = bytearray(8)
        b[4:8] = self.ident
        struct.pack_into("<I", b, 0, self._put_table(b, tree, self.root))
        return bytes(b)

    def _pad(self, b, a, extra=0):
        b.extend(bytes(-(len(b) + extra) % a))

    def _inline(self, b, p, t, v):
        """Write the inline part of v at p, which is already reserved."""
        if self.fmt(t):
            f = self.fmt(t)
            if f not in "fd?":
                v = int(v) & ((1 << 8 * struct.calcsize(f)) - 1)
                f = f.upper()
            struct.pack_into("<" + f, b, p, v)
        elif t in self.structs:
            for n, o, ft in self.layout(t)[0]:
                self._inline(b, p + o, ft, v[n])
        else:
            struct.pack_into("<I", b, p, self._put(b, t, v) - p)

    def _put(self, b, t, v):
        """Append v out of line and return its position."""
        if t == "string":
            s = v.encode("utf-8", "surrogateescape")
            self._pad(b, 4)
            p = len(b)
            b.extend(struct.pack("<I", len(s)) + s + b"\0")
            return p
        if t[0] == "[":
            e = t[1:-1]
            s, a = self.size(e)
            self._pad(b, 4)
            self._pad(b, max(a, 4), 4)
            p = len(b)
            b.extend(struct.pack("<I", len(v)) + bytes(s * len(v)))
            for i, x in enumerate(v):
                self._inline(b, p + 4 + i * s, e, x)
            return p
        if t in self.structs:
            s, a = self.size(t)
            self._pad(b, max(a, 4))
            p = len(b)
            b.extend(bytes(s))
            self._inline(b, p, t, v)
            return p
        return self._put_table(b, v, t)

    def _put_table(self, b, v, name):
        cells, size = {}, 4  # slot -> (offset in table, type, value)
        for f, t, i in self.slots[name]:
            if f not in v:
                continue
            todo = [(i, t, v[f])]
            if t in self.unions:
                todo = [(i - 1, "uint8", v[f]["type"]), (i, t, v[f])]
            elif t.strip("[]") in self.unions:
                todo = [(i - 1, "[uint8]", [x["type"] for x in v[f]]), (i, t, v[f])]
            for slot, ty, val in todo:
                s, a = self.size(ty)
                size = (size + a - 1) // a * a
                cells[slot] = (size, ty, val)
                size += s
        n = max(cells, default=-1) + 1
        self._pad(b, 8, 4 + 2 * n)
        vt = len(b)
        b.extend(struct.pack(f"<HH{n}H", 4 + 2 * n, size, *(cells[i][0] if i in cells else 0 for i in range(n))))
        p = len(b)
        b.extend(struct.pack("<i", p - vt) + bytes(size - 4))
        for o, t, x in cells.values():
            if t in self.unions:
                struct.pack_into("<I", b, p + o, self._put(b, self.unions[t][x["type"]][1], x["v"]) - (p + o))
            elif t.strip("[]") in self.unions:
                self._pad(b, 4)
                q = len(b)
                b.extend(struct.pack("<I", len(x)) + bytes(4 * len(x)))
                struct.pack_into("<I", b, p + o, q - (p + o))
                for j, y in enumerate(x):
                    struct.pack_into("<I", b, q + 4 + 4 * j, self._put(b, self.unions[t[1:-1]][y["type"]][1], y["v"]) - (q + 4 + 4 * j))
            else:
                self._inline(b, p + o, t, x)
        return p

    # ---- navigation
    def nodes(self, tree):
        """Yield (path, class, type, value) for every field and element. The class names the field without indices."""
        def walk(path, cls, t, v):
            yield path, cls, t, v
            if t in self.unions:
                m, mt = self.unions[t][v["type"]]
                if mt in self.tables:
                    yield from fields(path + ["v"], m, mt, v["v"])
            elif t[0] == "[":
                for i, x in enumerate(v):
                    yield from walk(path + [i], cls + "[]", t[1:-1], x)
            elif t in self.structs:
                for n, ft in self.structs[t]:
                    yield from walk(path + [n], f"{t}.{n}", ft, v[n])
            elif t in self.tables:
                yield from fields(path, None, t, v)

        def fields(path, owner, t, v):
            tag = owner or t
            if t in ("Decl", "Expr", "Pattern", "SemaTy"):  # the kind matters: a ClassDecl and a FuncDecl behave differently
                names = self.enums[dict(self.tables[t])["kind"]][1]
                k = v.get("kind", 1 if t == "SemaTy" else 0)
                tag = f"{t}({names[k] if 0 <= k < len(names) else k})"
            for f, ft in self.tables[t]:
                if f in v:
                    yield from walk(path + [f], f"{tag}.{f}", ft, v[f])
        yield from fields([], None, self.root, tree)
