"""Suite cjo: feed mutated .cjo files to cjc through --import-path.

Mutations work on the decoded tree (fbs.py), so nearly every file passes the FlatBuffers verifier and reaches the loader,
Sema, CHIR and code generation. Crashes are told apart by the functions on the stack, not by the mutation.
"""
import bisect, collections, copy, random, re, struct, threading, time

import cjo_seeds, fbs

LIMITS = "2048 20"  # MiB of address space, CPU seconds: cap runaway allocs so a bad length field fails cleanly, not OOM-kill the box
MODES = {"chir": ["--experimental", "--output-type=chir"], "obj": ["--experimental", "--output-type=obj", "-O2", "-o", "u.o"]}
SKIP = {"Package.version", "Package.cjoVersion", "Package.fullPkgName"}  # checked first; changing them stops the load
TABLE_OF = {**dict.fromkeys("type retType uppers types typeArgs upperBounds inheritedTypes instTys matchedParentTy aliasedTy".split(), "allTypes"),
            **dict.fromkeys("initializer defaultVal expr mapExpr operands exprs".split(), "allExprs")}
STATS = collections.Counter()


# ---------------------------------------------------------------- mutations: [verb, path, class, owner, value, note]
def get(tree, path):
    for k in path:
        tree = tree[k]
    return tree


def owner(tree, path):
    if len(path) > 1 and path[0] == "allDecls" and path[1] < len(tree["allDecls"]):
        return tree["allDecls"][path[1]].get("identifier", "")
    return ""


def apply(sch, tree, ops):
    """Edited copy of the tree. A path that moved (other SDK version) is found again by class and owner."""
    tree = copy.deepcopy(tree)
    for verb, path, cls, own, value, _ in ops:
        nodes = {tuple(p): c for p, c, _, _ in sch.nodes(tree)}
        if nodes.get(tuple(path)) != cls:
            path = next((list(p) for p, c in nodes.items() if c == cls and owner(tree, p) == own),
                        next((list(p) for p, c in nodes.items() if c == cls), None))
        if path is None:
            continue
        box, k = get(tree, path[:-1]), path[-1]
        if verb == "drop":
            del box[k]
        elif verb == "set":
            box[k] = copy.deepcopy(value)
        elif verb == "dup":
            box.insert(k, copy.deepcopy(box[k]))
    return tree


def classes(sch, tree):
    by = collections.defaultdict(list)
    for path, cls, t, v in sch.nodes(tree):
        if cls not in SKIP and cls.split(".")[0] != "CjoVersion":
            by[cls].append((path, t))
    return by


def table_of(cls):
    f = cls.rstrip("[]").split(".")[-1]
    return "allExprs" if cls == "FuncBody.body" else TABLE_OF.get(f, "allDecls")


def mutate(sch, tree, by, rng):
    cls = rng.choice(sorted(by))
    path, t = rng.choice(by[cls])
    v, own = get(tree, path), owner(tree, path)
    op = lambda verb, value=None, note="": [verb, path, cls, own, value, note]
    in_table = isinstance(path[-1], str) and not (len(path) > 1 and cls.split(".")[0] in sch.structs)
    if isinstance(path[-1], int) and rng.random() < 0.35:
        return op(rng.choice(["drop", "dup"]))
    if in_table and path[-1] != "v" and rng.random() < 0.12:
        return op("drop")
    if t in sch.enums:
        n = len(sch.enums[t][1])
        x = rng.choice([rng.randrange(n)] * 5 + [n, 255])
        return op("set", x, sch.enums[t][1][x] if x < n else "out of range")
    if t == "uint32" and cls.split(".")[0] not in sch.structs:
        tab = table_of(cls)
        n = len(tree.get(tab, []))
        x = rng.choice([rng.randint(1, max(n, 1))] * 8 + [0, n, n + 1, 0xffffffff])
        kinds = sch.enums[{"allTypes": "TypeKind", "allDecls": "DeclKind", "allExprs": "ExprKind"}[tab]][1]
        note = f"{tab}: {kinds[tree[tab][x - 1].get('kind', 1 if tab == 'allTypes' else 0)]}" if 0 < x <= n else "0" if not x else "out of range"
        return op("set", x, note)
    if t == "bool":
        return op("set", not v)
    if t in ("float32", "float64"):
        return op("set", rng.choice([0.0, -1.0, 1e38]))
    if sch.fmt(t):
        bits = 8 * struct.calcsize(sch.fmt(t))
        return op("set", rng.choice([0, 1, 2, -1, 1 << (bits - 1), (1 << (bits - 1)) - 1, v ^ (1 << rng.randrange(bits)), v ^ (1 << rng.randrange(bits))]))
    if t == "string":
        others = [get(tree, p) for c in by for p, ty in by[c][:3] if ty == "string"]
        return op("set", rng.choice(["", "\0", "x" * 70000, "../../x", "a.b.c", "std.core", "\udcff\udcfe", *others[:0], *rng.sample(others, min(4, len(others)))]))
    if t[0] == "[" and rng.random() < 0.5:
        return op("set", rng.choice([[], v[:1], v[::-1], v + v[-1:], v + v]), "resized")
    # A table, union or vector: replace it by another one of the same type from elsewhere in the file.
    same = [(c, p) for c in by for p, ty in by[c] if ty == t and p != path and p[:len(path)] != path]
    if not same:
        return op("drop") if in_table or isinstance(path[-1], int) else None
    c = rng.choice(sorted({c for c, _ in same}))
    p = rng.choice([p for d, p in same if d == c])
    return op("set", get(tree, p), "copy of " + c)


def describe(op):
    verb, _, cls, own, value, note = op
    text = {"drop": "remove ", "dup": "duplicate ", "set": "set "}[verb] + cls + (f" of {own!r}" if own else "")
    return text + (f" to {note or repr(value)[:60]}" if verb == "set" else "")


# ---------------------------------------------------------------- crash identification
class Functions:
    """Function starts of the stripped cjc, from its unwind table."""

    def __init__(self, path):
        b = path.read_bytes()
        shoff, = struct.unpack_from("<Q", b, 0x28)
        size, num, _ = struct.unpack_from("<HHH", b, 0x3a)
        self.starts = []
        phoff, = struct.unpack_from("<Q", b, 0x20)
        for i in range(struct.unpack_from("<H", b, 0x38)[0]):
            kind, _, off, va = struct.unpack_from("<IIQQ", b, phoff + 56 * i)
            if kind == 0x6474e550:  # PT_GNU_EH_FRAME: version, encodings, then a sorted table relative to the header
                assert b[off + 1:off + 4] == b"\x1b\x03\x3b", "unexpected .eh_frame_hdr encoding"
                n, = struct.unpack_from("<I", b, off + 8)
                self.starts = [va + struct.unpack_from("<i", b, off + 12 + 8 * j)[0] for j in range(n)]

    def of(self, addr):
        return self.starts[max(0, bisect.bisect_right(self.starts, addr) - 1)] if self.starts else addr


def crash_key(funcs, text):
    """(kind, stack key) from a CR_OUT file."""
    head, *lines = text.splitlines()
    frames = [l.split() for l in lines]
    kind = "throw " + head[2:] if head[0] == "X" else {"11": "segv", "6": "abort", "8": "fpe", "7": "bus", "4": "ill"}.get(head.split()[1], head)
    own = [funcs.of(int(a, 16) - 1) for m, a in frames if m == "cjc"]
    count = collections.Counter(own)
    if len(frames) >= 96 and count:
        loop = sorted(f for f, n in count.items() if n >= 3)
        return "stack overflow", "loop:" + ",".join(f"{f:x}" for f in loop[:6])
    uniq = [f for i, f in enumerate(own) if i == 0 or f != own[i - 1]]
    return kind, ",".join(f"{f:x}" for f in uniq[:2]) or "outside cjc"


# ---------------------------------------------------------------- run
class Target:
    def __init__(self, sdk, build, run_class):
        self.sdk, self.build, self.Run = sdk, build, run_class
        self.schema = fbs.Schema((build / "schema" / "CjoFormat.fbs").read_text())
        self.funcs, self.seeds, self.lock = Functions(sdk / "bin" / "cjc"), {}, threading.Lock()

    def seed(self, name):
        with self.lock:
            if name not in self.seeds:
                r = self.Run(self.sdk, {"lib.cj": cjo_seeds.SEEDS[name][0]}, ["lib.cj", "--output-type=staticlib"])
                if r.rc:
                    raise SystemExit(f"cjo seed '{name}' does not compile:\n{r.out}")
                raw = (r.work / "demo.cjo").read_bytes()
                r.close()
                tree = self.schema.decode(raw)
                if self.schema.decode(self.schema.encode(tree)) != tree:
                    raise SystemExit("CjoFormat.fbs does not match this SDK; update build/schema")
                self.seeds[name] = (raw, tree, classes(self.schema, tree))
            return self.seeds[name]

    def data(self, case):
        raw, tree, _ = self.seed(case["seed_lib"])
        if "flips" in case:
            b = bytearray(raw)
            for pos, x in case["flips"]:
                b[pos % len(b)] ^= x
            return bytes(b[:case.get("cut", len(b))])
        return self.schema.encode(apply(self.schema, tree, case["ops"]))

    def execute(self, case):
        """Returns (class of outcome, stack key, output)."""
        def setup(r):
            (r.work / "demo.cjo").write_bytes(self.data(case))
        r = self.Run(self.sdk, {"use.cj": cjo_seeds.SEEDS[case["seed_lib"]][1]}, ["use.cj", "--import-path", ".", *MODES[case["mode"]]],
                     {"LD_PRELOAD": str(self.build / "crash.so"), "CR_OUT": "{root}/cr", "CR_LIMITS": LIMITS}, setup)
        cr = (r.root / "cr").read_text(errors="replace") if (r.root / "cr").exists() else ""
        canary, sources = r.canary_ok, r.sources_ok
        r.close()
        if not canary:
            return "outside modified", "a file outside the package was changed or deleted", r.out
        if not sources:
            return "source modified", "the consumer source file was changed or deleted", r.out
        if r.hang or r.rc in (-24, 152):
            return "hang", "time limit", r.out
        if r.rc < 0 or r.rc >= 128:
            if cr:
                return (*crash_key(self.funcs, cr), r.out)
            # Died on a fatal signal but the preload captured no stack (e.g. in a forked child):
            # still classify by the signal, so the symptom family is stable across runs.
            signo = -r.rc if r.rc < 0 else r.rc - 128
            name = {11: "segv", 6: "abort", 8: "fpe", 7: "bus", 4: "ill", 5: "trap"}.get(signo)
            return (name or f"exit {r.rc}", "no stack", r.out)
        m = re.search(r"Internal Compiler Error[^\n]*\n?[^\n]*", r.out)
        if m:
            return "internal error", re.sub(r"\d+|'[^']*'", "#", m[0])[:120], r.out
        if re.search(r"command failed|LLVM ERROR", r.out):
            line = next(l for l in r.out.splitlines() if re.search(r"error|ERROR", l))
            return "backend error", re.sub(r"/\S+|[\d'\"%@]\S*", "#", line)[:120], r.out
        if r.rc == 0:
            return "accepted", "", r.out
        return ("rejected by verifier" if re.search(r"(failed to load|broken|damaged|invalid|corrupt)[^\n]*(cjo|package|module|ast)", r.out, re.I) else "diagnosed"), "", r.out


BAD = lambda kind: kind not in ("accepted", "diagnosed", "rejected by verifier")


def generate(target, seed):
    rng = random.Random(seed)
    lib = rng.choice(sorted(cjo_seeds.SEEDS))
    raw, tree, by = target.seed(lib)
    case = {"suite": "cjo", "seed_lib": lib, "mode": rng.choice(["chir", "chir", "chir", "obj"])}
    if rng.random() < 0.05:
        case["flips"] = [[rng.randrange(len(raw)), rng.randrange(1, 256)] for _ in range(rng.choice([1, 1, 4, 16]))]
        if rng.random() < 0.2:
            case["cut"] = rng.randrange(len(raw))
        return case
    ops = [mutate(target.schema, tree, by, rng) for _ in range(rng.choice([1, 1, 1, 2, 3, 5]))]
    case["ops"] = [o for o in ops if o] or [["drop", ["allTypes"], "Package.allTypes", "", None, ""]]
    return case


def sweep(target):
    """The two families already reported upstream: a missing field, and an extreme number."""
    seen = set()
    for lib in sorted(cjo_seeds.SEEDS):
        _, tree, by = target.seed(lib)
        for cls in sorted(by):
            path, t = by[cls][len(by[cls]) // 2]
            if cls in seen:
                continue
            seen.add(cls)
            own = owner(tree, path)
            if isinstance(path[-1], str) and cls.split(".")[0] not in target.schema.structs:
                yield "missing field", {"suite": "cjo", "seed_lib": lib, "mode": "chir", "ops": [["drop", path, cls, own, None, ""]]}
            if t != "bool" and target.schema.fmt(t) and target.schema.fmt(t) not in "fd" and t not in target.schema.enums:
                for x in (0x7fffffff, 0xfffffffe, 0):
                    yield "extreme number", {"suite": "cjo", "seed_lib": lib, "mode": "chir", "ops": [["set", path, cls, own, x, hex(x)]]}


def minimise(target, case, kind, key, end):
    if "ops" not in case:
        return case
    i = 0
    while len(case["ops"]) > 1 and i < len(case["ops"]) and time.time() < end:
        t = {**case, "ops": case["ops"][:i] + case["ops"][i + 1:]}
        if target.execute(t)[:2] == (kind, key):
            case = t
        else:
            i += 1
    if case["mode"] == "obj" and target.execute({**case, "mode": "chir"})[:2] == (kind, key):
        case = {**case, "mode": "chir"}
    return case


def signature(case, kind):
    """Version-stable: the outcome class and the structural trigger, not raw addresses (those shift per build)."""
    if "flips" in case:
        trig = "byte-flip" + ("+truncate" if "cut" in case else "")
    else:
        trig = ",".join(sorted({f"{verb} {cls}" for verb, _p, cls, _o, _v, _n in case["ops"]}))
    return f"cjo|{kind}|{trig}"[:200]


def describe_case(case):
    head = f"seed_lib={case['seed_lib']} mode={case['mode']}"
    if "flips" in case:
        return head + f"; byte flips at {[p for p, _ in case['flips']]}" + (f", truncated to {case['cut']}" if 'cut' in case else "")
    return head + "\n" + "\n".join("  " + describe(o) for o in case["ops"])
