"""Random inputs for the rand suite: programs with a known output, compiler options, faults. No I/O here."""

BIG = 60


def t_loop(n, a, b):
    s = 0
    for i in range(a + 3):
        s += i * b if i % 2 == 0 else i
    return (f"func p{n}(): Unit {{\n    var s = 0\n    for (i in 0..{a + 3}) {{\n        if (i % 2 == 0) {{ s += i * {b} }} else {{ s += i }}\n    }}\n"
            f"    println(\"{n} loop ${{s}}\")\n}}\n"), [f"{n} loop {s}"]


def t_string(n, a, b):
    return (f"func p{n}(): Unit {{\n    let sb = StringBuilder()\n    for (i in 0..{a % 7 + 1}) {{ sb.append(\"é中${{i + {b}}};\") }}\n    println(\"{n} string ${{sb}}\")\n}}\n",
            [f"{n} string " + "".join(f"é中{i + b};" for i in range(a % 7 + 1))])


def t_collection(n, a, b):
    xs = [(i * b + a) % 17 for i in range(9)]
    return (f"func p{n}(): Unit {{\n    let m = HashMap<Int64, Int64>()\n    for (i in 0..9) {{ m[i] = (i * {b} + {a}) % 17 }}\n    var s = 0\n"
            f"    for ((k, v) in m) {{ s += k * v }}\n    let l = ArrayList<Int64>()\n    for (i in 0..9) {{ l.add(m[i]) }}\n"
            f"    println(\"{n} collection ${{s}} ${{l[4]}} ${{l.size}}\")\n}}\n"), [f"{n} collection {sum(i * x for i, x in enumerate(xs))} {xs[4]} 9"]


def t_class(n, a, b):
    return (f"interface I{n} {{\n    func v(): Int64\n    func w(): Int64 {{ v() + 1 }}\n}}\n"
            f"open class A{n} <: I{n} {{\n    protected let x: Int64\n    init(x: Int64) {{ this.x = x }}\n    public open func v(): Int64 {{ x }}\n}}\n"
            f"class B{n} <: A{n} {{\n    init(x: Int64) {{ super(x) }}\n    public override func v(): Int64 {{ x * {b} }}\n}}\n"
            f"func p{n}(): Unit {{\n    let xs: Array<I{n}> = [A{n}({a}), B{n}({a})]\n    for (x in xs) {{ println(\"{n} class ${{x.w()}}\") }}\n}}\n"), [f"{n} class {a + 1}", f"{n} class {a * b + 1}"]


def t_generic(n, a, b):
    return (f"struct S{n}<T> where T <: Comparable<T> {{\n    let x: T\n    let y: T\n    init(x: T, y: T) {{ this.x = x; this.y = y }}\n    func big(): T {{ if (x > y) {{ x }} else {{ y }} }}\n}}\n"
            f"func p{n}(): Unit {{\n    println(\"{n} generic ${{S{n}<Int64>({a}, {b}).big()}} ${{S{n}<String>(\"a{a}\", \"b\").big()}}\")\n}}\n"), [f"{n} generic {max(a, b)} b"]


def t_enum(n, a, b):
    return (f"enum E{n} {{\n    | Leaf(Int64)\n    | Node(E{n}, E{n})\n}}\nfunc sum{n}(e: E{n}): Int64 {{\n    match (e) {{\n        case Leaf(x) => x\n        case Node(l, r) => sum{n}(l) + sum{n}(r)\n    }}\n}}\n"
            f"func p{n}(): Unit {{\n    println(\"{n} enum ${{sum{n}(E{n}.Node(E{n}.Leaf({a}), E{n}.Node(E{n}.Leaf({b}), E{n}.Leaf(1))))}}\")\n}}\n"), [f"{n} enum {a + b + 1}"]


def t_closure(n, a, b):
    return (f"func mk{n}(k: Int64): (Int64) -> Int64 {{ {{ x: Int64 => x * k + {b} }} }}\n"
            f"func p{n}(): Unit {{\n    let f = mk{n}({a})\n    println(\"{n} closure ${{f(f(2))}}\")\n}}\n"), [f"{n} closure {(2 * a + b) * a + b}"]


def t_exception(n, a, b):
    return (f"func th{n}(x: Int64): Int64 {{\n    if (x > {a}) {{ throw IllegalArgumentException(\"big ${{x}}\") }}\n    x\n}}\n"
            f"func p{n}(): Unit {{\n    var s = 0\n    for (i in [{a}, {a + b + 1}]) {{\n        try {{ s += th{n}(i) }} catch (e: IllegalArgumentException) {{ println(\"{n} exception ${{e.message}}\") }} finally {{ s += 1 }}\n    }}\n"
            f"    println(\"{n} exception ${{s}}\")\n}}\n"), [f"{n} exception big {a + b + 1}", f"{n} exception {a + 2}"]


def t_spawn(n, a, b):
    return (f"func p{n}(): Unit {{\n    let f = spawn {{ => {a} * {b} }}\n    println(\"{n} spawn ${{f.get()}}\")\n}}\n"), [f"{n} spawn {a * b}"]


def t_global(n, a, b):
    return (f"let g{n} = init{n}()\nvar h{n} = g{n} * 2\nfunc init{n}(): Int64 {{ {a} + {b} }}\nfunc p{n}(): Unit {{\n    h{n} += 1\n    println(\"{n} global ${{g{n}}} ${{h{n}}}\")\n}}\n"), [f"{n} global {a + b} {2 * (a + b) + 1}"]


def t_big(n, a, b):
    """Many functions and string constants, so that outputs exceed stream buffers."""
    fs = "".join(f"func q{n}_{i}(x: Int64): Int64 {{ let s = \"text {n} {i} {a}\"; x * {i % 5 + 1} % 1009 + s.size }}\n" for i in range(BIG))
    x = b
    for i in range(BIG):
        x = x * (i % 5 + 1) % 1009 + len(f"text {n} {i} {a}")
    calls = "".join(f"    x = q{n}_{i}(x)\n" for i in range(BIG))
    return fs + f"func p{n}(): Unit {{\n    var x = {b}\n{calls}    println(\"{n} big ${{x}}\")\n}}\n", [f"{n} big {x}"]


TEMPLATES = {f.__name__[2:]: f for f in (t_loop, t_string, t_collection, t_class, t_generic, t_enum, t_closure, t_exception, t_spawn, t_global, t_big)}


def program(kind, parts, nfiles):
    """parts: [[id, template, a, b]]. Returns {file: source} and the expected output lines."""
    head = ("package demo\n" if kind != "exe" else "") + "import std.collection.*\n"
    names = (["main.cj"] if kind == "exe" else ["a.cj"]) + [f"m{i}.cj" for i in range(1, nfiles)]
    out, want = {n: head for n in names}, []
    for i, (n, t, a, b) in enumerate(parts):
        code, lines = TEMPLATES[t](n, a, b)
        out[names[i % len(names)]] += code
        want += lines
    calls = "".join(f"    p{p[0]}()\n" for p in parts)
    out[names[0]] += (f"main(): Int64 {{\n{calls}    return 0\n}}\n" if kind == "exe" else f"public func run(): Unit {{\n{calls}}}\n")
    return out, want


# Each entry is one group; at most one choice of a group is used. {root} is the private tree of the run.
OPTIONS = [
    [["-O0"], ["-O1"], ["-O2"], ["-O2"], ["-Os"], ["-Oz"]],
    [["--lto=full"], ["--lto=thin"]],
    [["--incremental-compile"]], [["--incremental-compile"]],
    [["-g"]], [["-s"]],
    [["--static"], ["--static-std"], ["--dy-std"]],
    [["--save-temps", "temps"]], [["--output-dir", "out"]],
    [["-p"]],
    [["-j", "1"], ["-j", "8"], ["--apc"]],
    [["--set-runtime-rpath"]], [["--coverage"]], [["--pgo-instr-gen"]],
    [["--trimpath", "{root}/work"]], [["--compat-version", "1.3"]], [["--module-name", "demo"]],
    [["--fobf-all"], ["--fobf-string"], ["--fobf-const"], ["--fobf-layout"], ["--fobf-cf-flatten"], ["--fobf-cf-bogus"]],
    [["--obf-seed", "7"]], [["--obf-level", "9"]],
    [["--disable-reflection"]], [["--stack-trace-format", "all"], ["--stack-trace-format", "simple"]],
    [["--int-overflow", "wrapping"], ["--int-overflow", "saturating"]], [["--fast-math"]],
    [["--profile-compile-time"]], [["--profile-compile-memory"]],
    [["--dump-ast"], ["--dump-chir"], ["--dump-ir"], ["--dump-all"]],
    [["--fchir-constant-propagation"], ["--fno-chir-constant-propagation"]],
    [["--fchir-function-inlining"], ["--fno-chir-function-inlining"]],
    [["--fchir-devirtualization"], ["--fno-chir-devirtualization"]],
    [["--discard-eh-frame"]], [["-V"]], [["--diagnostic-format=json"], ["--diagnostic-format=noColor"]],
    [["-Woff", "all"], ["-Won", "all"]], [["--mock", "on"], ["--mock", "off"]], [["--export-for-test"]],
]


def config(rng, places):
    kind = rng.choice(["exe"] * 6 + ["staticlib", "staticlib", "dylib", "dylib"])
    ids = list(range(1, rng.choice([1, 2, 3, 5]) + 1))
    parts = [[i, rng.choice(list(TEMPLATES)), rng.randint(1, 60), rng.randint(1, 60)] for i in ids]
    opts = [rng.choice(g) for g in rng.sample(OPTIONS, rng.choice([1, 2, 2, 3, 3, 4, 5, 7]))]
    opts = [o for i, o in enumerate(opts) if o not in opts[:i]]
    if kind == "exe" and ["--export-for-test"] in opts:
        opts.remove(["--export-for-test"])  # builds a test runner instead of running main
    edit = None
    if rng.random() < 0.5:  # change the program and compile again in the same directory
        edit = rng.choice([["change", rng.choice(ids), rng.randint(61, 99)], ["add", rng.choice(list(TEMPLATES)), rng.randint(1, 60)], ["drop", ids[-1], 0]])
        if edit[0] == "drop" and len(ids) == 1:
            edit = None
    return {"suite": "rand", "kind": kind, "parts": parts, "files": rng.choice([1, 1, 2, 3]), "opts": opts,
            "place": f"x{rng.choice(places)}y" if rng.random() < 0.12 else None, "edit": edit, "faults": []}


def edited(parts, edit):
    if edit[0] == "change":
        return [[n, t, edit[2], b] if n == edit[1] else [n, t, a, b] for n, t, a, b in parts]
    if edit[0] == "add":
        return parts + [[max(p[0] for p in parts) + 1, edit[1], edit[2], 5]]
    return [p for p in parts if p[0] != edit[1]] or parts


ERRNOS = {"open_r": [5, 13, 24], "open_w": [13, 24, 28, 30], "write": [5, 28, 122], "mkdir": [13, 28], "rename": [13, 28],
          "unlink": [13, 16], "rmdir": [16], "spawn": [11, 12]}


def fault(rng, calls):
    """One random fault at a call that a clean run is known to make."""
    ops = sorted({c[0] for c in calls if c[0] in ERRNOS})
    op = rng.choice(ops)
    key = rng.choice(sorted({c[1] for c in calls if c[0] == op}))
    k = rng.choice([c[2] for c in calls if c[0] == op and c[1] == key])
    acts = [f"E{e}" for e in ERRNOS[op]] * 2 + ["S2", "S15"]
    if op == "write":
        acts += ["P"] * 3
    if op == "rmdir":
        acts += ["W{root}/outside"] * 3
    return [op, key, k, rng.choice(acts)]
