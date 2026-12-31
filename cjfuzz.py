#!/usr/bin/env python3
"""Robustness fuzzing for the cjc driver and FileUtil. See README.md."""
import argparse, concurrent.futures as cf, hashlib, json, os, random, re, shutil, signal, subprocess, sys, tempfile, time
from pathlib import Path

import gen
import cjo

HERE = Path(__file__).resolve().parent
BUILD = HERE / "build"
TIMEOUT = 60
ANSI = re.compile(r"\x1b\[[0-9;]*m")
HASHED = re.compile(r"(?<![0-9a-zA-Z])[0-9a-f]{13,16}(?![0-9a-zA-Z])")
# Names or contents vary, or they are only debug dumps and measurements; nothing depends on them.
NOT_OUTPUT = re.compile(r"llvmcache|\.cached/.*\.log$|_(AST|CHIR|IR)(/|$)|\.(time|mem|info)\.prof$")

# ---------------------------------------------------------------- scenarios
MAIN = 'main(): Int64 { println("hi"); return 0 }\n'
LIB = "package demo\npublic func f(): Int64 { 1 }\n"
SCENARIOS = {  # name: (sources, cjc arguments)
    "exe": ({"main.cj": MAIN}, ["main.cj", "-o", "app"]),
    "staticlib": ({"a.cj": LIB}, ["a.cj", "--output-type=staticlib"]),
    "dylib": ({"a.cj": LIB}, ["a.cj", "--output-type=dylib"]),
    "obj": ({"main.cj": MAIN}, ["--experimental", "--output-type=obj", "main.cj", "-o", "out.o"]),
    "chir": ({"a.cj": LIB}, ["--experimental", "--output-type=chir", "a.cj"]),
    "incremental": ({"main.cj": MAIN}, ["--experimental", "--incremental-compile", "main.cj", "-o", "app"]),
    "thinlto": ({"main.cj": MAIN}, ["--lto=thin", "main.cj", "-o", "app"]),
    "error": ({"main.cj": "main() { undefinedName }\n"}, ["main.cj", "-o", "app"]),
}


# ---------------------------------------------------------------- one cjc run
def snapshot(d):
    out = {}
    for p in sorted(Path(d).rglob("*")):
        rel = str(p.relative_to(d))
        if p.is_symlink():
            out[rel] = ("link", os.readlink(p))
        elif p.is_file():
            out[rel] = ("file", p.stat().st_size, hashlib.sha256(p.read_bytes()).hexdigest())
        else:
            out[rel] = ("dir",)
    return out


class Run:
    """Compile in a private tree: work/ (sources), tmp/ (TMPDIR), outside/ (files nobody may touch)."""

    def __init__(self, sdk, files, args, extra_env=None, setup=None, proj="proj", cwd=None):
        self.root = Path(tempfile.mkdtemp(prefix="cjfuzz-", dir=os.environ.get("CJFUZZ_TMP"))).resolve()
        self.work = self.root / "work" / proj
        self.work.mkdir(parents=True)
        (self.root / "tmp").mkdir()
        deep = self.root / "outside" / "deep"
        deep.mkdir(parents=True)
        (deep.parent / "k1").write_text("KEEP")
        (deep / "k2").write_text("KEEP")
        if setup:
            setup(self)
        self.outside = snapshot(self.root / "outside")
        self.env = {k: v for k, v in os.environ.items() if k not in ("TMPDIR", "LD_PRELOAD") and not k.startswith("FI_")}
        rt = next((sdk / "runtime" / "lib").glob("linux_*_cjnative"))
        self.env.update(CANGJIE_HOME=str(sdk), PATH=f"{sdk}/bin:{sdk}/tools/bin:{self.env['PATH']}",
                        LD_LIBRARY_PATH=f"{rt}:{sdk}/tools/lib", TMPDIR=str(self.root / "tmp"), FI_ROOT=str(self.root))
        self.cjc = str(sdk / "bin" / "cjc")
        self.compile(files, args, extra_env, cwd)

    def compile(self, files, args, extra_env=None, cwd=None):
        """Can be called again to build in the same tree, for example after an edit."""
        for n, c in files.items():
            (self.work / n).parent.mkdir(exist_ok=True)
            (self.work / n).write_text(c)
        env = {**self.env, **{k: v.replace("{root}", str(self.root)) for k, v in (extra_env or {}).items()}}
        args = [a.replace("{root}", str(self.root)) for a in args]
        t0 = time.time()
        p = subprocess.Popen(["cjc", *args], cwd=cwd or self.work, env=env, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, executable=self.cjc)
        self.hang = False
        try:
            out = p.communicate(timeout=TIMEOUT)[0]
        except subprocess.TimeoutExpired:
            self.hang = True
            os.killpg(p.pid, signal.SIGKILL)
            out = p.communicate()[0]
        self.rc, self.time = p.returncode, time.time() - t0
        self.out = ANSI.sub("", out.decode("utf-8", "replace"))
        # Tools started by cjc may outlive it; let them finish before looking at the tree.
        end = time.time() + 1.0
        while time.time() < end:
            try:
                os.killpg(p.pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.02)
        self.files = snapshot(self.root / "work")
        self.left = sorted(os.listdir(self.root / "tmp"))
        self.canary_ok = snapshot(self.root / "outside") == self.outside
        self.sources_ok = all((self.work / n).is_file() and (self.work / n).read_text() == c for n, c in files.items())

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


# ---------------------------------------------------------------- findings
def finding(sig, detail, repro):
    return {"sig": sig, "detail": detail.strip()[:600], "repro": repro}


def norm(key):
    """Merge equivalent files (parallel shards, hashed cache names) so signatures do not depend on core count."""
    key = re.sub(r"(^|/)\d+-", r"\1N-", key)
    return HASHED.sub("HASH", key)


def basic_checks(r, tag, repro, killed=False):
    res = []
    if r.hang:
        res.append(finding(f"hang|{tag}", f"no exit within {TIMEOUT}s", repro))
    elif not killed and (r.rc < 0 or r.rc >= 128):
        res.append(finding(f"crash|{tag}", f"rc={r.rc}\n{r.out}", repro))
    elif not killed and r.rc != 0 and not r.out.strip():
        res.append(finding(f"silent-error|{tag}", f"rc={r.rc} without any message", repro))
    if not r.canary_ok:
        res.append(finding(f"outside-modified|{tag}", "files outside the project were changed or deleted", repro))
    if not r.sources_ok:
        res.append(finding(f"source-modified|{tag}", "an input source file was changed or deleted", repro))
    return res


# ---------------------------------------------------------------- suite: fault
ACTIONS = {
    "open_r": ["E5", "E24"], "open_w": ["E13", "E28"], "write": ["E28"], "mkdir": ["E28"], "rename": ["E28"],
    "spawn": ["E11", "E12"], "rmdir": ["W{root}/outside"], "unlink": [],
}
SIGNALS = ["S2", "S15", "S1"]
SIGNAL_OPS = {"mkdir", "open_w", "spawn"}


def clean_pair(sdk, files, args, proj="proj", setup=None):
    """Two clean runs in different directories; only files identical in both are compared strictly."""
    runs, log = [], ""
    for _ in range(2):
        r = Run(sdk, files, args, {"LD_PRELOAD": str(BUILD / "fi.so"), "FI_LOG": "{root}/log"}, setup, proj)
        if (r.root / "log").exists():
            log = (r.root / "log").read_text()
        runs.append(r)
        r.close()
    a, b = runs
    return a, b, {"rc": a.rc, "strict": {k: v for k, v in a.files.items() if b.files.get(k) == v}, "all": a.files,
                  "calls": sorted({tuple(line.split("\t")) for line in log.splitlines()}), "left": a.left}


def baseline(sdk, scen):
    a, b, base = clean_pair(sdk, *SCENARIOS[scen])
    if a.rc != b.rc or (a.rc != 0) != (scen == "error"):
        raise SystemExit(f"baseline of scenario '{scen}' is broken: rc={a.rc}/{b.rc}\n{a.out}")
    return base


def fault_cases(base, scen):
    seen = set()
    for op, key, k in base["calls"]:
        acts = ACTIONS.get(op, []) + (SIGNALS if op in SIGNAL_OPS else [])
        if op == "rmdir" and "/" in key.replace("tmp/cangjie-tmp", "", 1):
            continue  # rmdir on a file entry: always fails, nothing to race with
        for act in acts:
            ident = (op, norm(key), act, k if op in ("rmdir", "spawn") and k == "0" else min(int(k), 1))
            if ident not in seen:
                seen.add(ident)
                yield {"suite": "fault", "scenario": scen, "op": op, "key": key, "k": k, "act": act}


SIGNAME = {"S1": "SIGHUP", "S2": "SIGINT", "S15": "SIGTERM"}


def inject(faults):
    return {"LD_PRELOAD": str(BUILD / "fi.so"), "FI_FAULTS": "\n".join("\t".join(f) for f in faults), "FI_HIT": "{root}/hit"}


def silent_failures(r, base, tag, repro):
    """cjc returned 0 although an output is missing, empty or not what a clean build produces."""
    res = []
    if r.rc == 0 and base["rc"] == 0:
        for k, v in base["all"].items():
            if NOT_OUTPUT.search(k):
                continue
            now = r.files.get(k)
            if now is None or (v[0] == "file" and v[1] and not now[1]) or (k in base["strict"] and now != v):
                state = "missing" if now is None else "empty" if v[0] == "file" and not now[1] else "different"
                res.append(finding(f"silent-failure|{tag}|proj/{norm(k.partition('/')[2])}", f"rc=0 but output {k} is {state}", repro))
    return res


MISSED = []  # faults that never happened; these prove nothing


def run_fault(sdk, case, bases):
    scen, act = case["scenario"], case["act"]
    base = bases.get(scen) or bases.setdefault(scen, baseline(sdk, scen))
    files, args = SCENARIOS[scen]
    r = Run(sdk, files, args, inject([[case["op"], case["key"], case["k"], act]]))
    if not (r.root / "hit").exists():
        MISSED.append(case)
    killed = act[0] == "S"
    kind = {"E": "fail", "S": "signal", "W": "swap"}[act[0]]
    tag = f"{kind}:{case['op']}:{norm(case['key'])}"
    res = basic_checks(r, tag, case, killed)
    res += silent_failures(r, base, tag, case)
    if r.left and not base["left"] and kind != "swap" and not r.hang:
        name = SIGNAME.get(act, "fail")
        res.append(finding(f"temp-leftover|{name}", f"{tag}: {r.left}", case))
    r.close()
    return res


# ---------------------------------------------------------------- suite: cli
PIECES = ["`", "'", '"', "$HOME", "$(x)", ";", "&", "|", "*", "?", "#", "~", "%s", "=", ",", ":", "@", "+", "[a]", "{b}",
          "\\", "(", ")", "!", " ", "  ", ".", "..", "-", "--", "é", "中文", "😀", "\t", "\u200b", "a" * 150]
POSITIONS = {  # where the odd name goes; {n} is replaced by it
    "project-dir": ("{n}", ["main.cj", "-o", "app"]),
    "project-dir-thinlto": ("{n}", ["--lto=thin", "main.cj", "-o", "app"]),
    "project-dir-incremental": ("{n}", ["--experimental", "--incremental-compile", "main.cj", "-o", "app"]),
    "output-name": ("proj", ["main.cj", "-o", "./{n}"]),
    "output-dir": ("proj", ["main.cj", "--output-dir", "./{n}", "-o", "app"]),
    "save-temps": ("proj", ["main.cj", "--save-temps", "./{n}", "-o", "app"]),
}


def cli_run(sdk, pos, name):
    proj, args = POSITIONS[pos]

    def setup(r):
        if pos in ("output-dir", "save-temps"):
            (r.work / name).mkdir()
    r = Run(sdk, {"main.cj": MAIN}, [a.replace("{n}", name) for a in args], setup=setup, proj=proj.replace("{n}", name))
    # Tree with the odd name replaced, so that it can be compared with the run using a plain name.
    r.tree = {HASHED.sub("HASH", k.replace(name, "NAME")) for k in r.files if "llvmcache" not in k}
    r.close()
    return r


def cli_violations(sdk, pos, name, plain):
    r = cli_run(sdk, pos, name)
    v = {f.pop("sig"): f["detail"] for f in basic_checks(r, pos, None)}
    if r.rc != plain.rc:
        v[f"rc-mismatch|{pos}"] = f"rc={r.rc}, but {plain.rc} with a plain name\n{r.out}"
    elif r.tree != plain.tree:
        v[f"tree-mismatch|{pos}"] = f"extra={sorted(r.tree - plain.tree)[:5]} missing={sorted(plain.tree - r.tree)[:5]}"
    if r.left:
        v[f"temp-leftover|{pos}"] = str(r.left)
    return v


def cli_cases(seed):
    rng = random.Random(seed)
    for pos in POSITIONS:
        for p in PIECES:
            yield {"suite": "cli", "position": pos, "pieces": ["x", p, "y"]}
    while True:
        yield {"suite": "cli", "position": rng.choice(list(POSITIONS)),
               "pieces": [rng.choice(PIECES + ["x", "y", "z"]) for _ in range(rng.randint(2, 5))]}


def usable(pieces):
    n = "".join(pieces)
    return n.strip(".") != "" and len(n.encode()) < 240 and n != "NAME"


def run_cli(sdk, case, plains):
    pos, pieces = case["position"], list(case["pieces"])
    if not usable(pieces):
        return []
    plain = plains.get(pos) or plains.setdefault(pos, cli_run(sdk, pos, "plain"))
    res = []
    for sig, detail in cli_violations(sdk, pos, "".join(pieces), plain).items():
        cur, i = pieces, 0
        while i < len(cur) and len(cur) > 1:  # drop pieces that are not needed
            t = cur[:i] + cur[i + 1:]
            if usable(t) and sig in cli_violations(sdk, pos, "".join(t), plain):
                cur = t
            else:
                i += 1
        res.append(finding(f"{sig}|{''.join(cur)!r}", detail, {**case, "pieces": cur}))
    return res


# ---------------------------------------------------------------- suite: rand
STATS = {"configs": 0, "rejected": {}, "faults": 0, "unhit": 0}
PLACES = [p for p in PIECES if p not in ("`", "%s", "a" * 150) and "/" not in p]  # these two are known to break and covered by cli
TOOL_ERROR = re.compile(r"command failed|undefined (symbol|reference)|ld\.lld: error|LLVM ERROR|IO failure")


def rand_args(case):
    """Command line and source files (after moving them into src/ for -p)."""
    flat = [x for o in case["opts"] for x in o if x != "-p"]
    pkg = ["-p"] in case["opts"]
    outdir = "out" if ["--output-dir", "out"] in case["opts"] else ""

    def build(parts):
        src, want = gen.program(case["kind"], parts, case["files"])
        src = {("src/" + n if pkg else n): c for n, c in src.items()}
        args = ["--experimental", *(["-p", "src"] if pkg else src), *flat]
        args += ["-o", "app"] if case["kind"] == "exe" else [f"--output-type={case['kind']}"]
        return src, args, want
    return build, outdir


def rand_dirs(r):
    for d in ("temps", "out"):
        (r.work / d).mkdir()


def product_check(r, case, outdir, want):
    """Run the program (or link the library into one and run that). Returns {kind: detail}."""
    d = r.work / outdir
    if case["kind"] == "exe":
        exe = d / "app"
        if not exe.exists():
            return {"no-output": "rc=0 but the program does not exist"}
    else:
        if {o[0] for o in case["opts"]} & {"--lto=full", "--lto=thin", "--coverage", "--pgo-instr-gen"}:
            return {}  # the user of such a library needs matching options
        if not (d / "demo.cjo").exists():
            return {"no-output": "rc=0 but demo.cjo does not exist"}
        use = r.root / "use"
        use.mkdir(exist_ok=True)
        (use / "u.cj").write_text("import demo.*\nmain(): Int64 { run(); return 0 }\n")
        exe = use / "u"
        p = subprocess.run([r.cjc, "u.cj", "--import-path", str(d), "-L", str(d), "-ldemo", "-o", "u"], cwd=use, env=r.env,
                           stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=TIMEOUT)
        if p.returncode:
            return {"unusable-library": f"linking a program against it fails: rc={p.returncode}\n" + ANSI.sub("", p.stdout + p.stderr)}
    rundir = r.root / "run"
    rundir.mkdir(exist_ok=True)
    env = {**r.env, "LD_LIBRARY_PATH": f"{r.env['LD_LIBRARY_PATH']}:{d}"}
    try:
        p = subprocess.run([str(exe)], cwd=rundir, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
    except (subprocess.TimeoutExpired, OSError) as e:
        return {"bad-program": f"cannot run the program: {type(e).__name__}"}
    got = p.stdout.decode("utf-8", "replace").splitlines()
    if p.returncode or got != want:
        diff = next((f"line {i + 1}: expected {w!r}, got {g!r}" for i, (w, g) in enumerate(zip(want, got)) if w != g), f"{len(got)} of {len(want)} lines")
        return {"bad-program": f"program rc={p.returncode}; {diff}\n{p.stderr.decode('utf-8', 'replace')[:300]}"}
    return {}


def build_check(r, case, outdir, want):
    v = {f["sig"].rstrip("|"): f["detail"] for f in basic_checks(r, "", None)}
    if r.left:
        v["temp-leftover"] = str(r.left)
    if not v and r.rc:
        v["tool-error" if TOOL_ERROR.search(r.out) else "rejected"] = f"rc={r.rc}\n{r.out}"
    elif r.rc == 0:
        v.update(product_check(r, case, outdir, want))
    return v


def rand_clean(sdk, case):
    """No faults: every accepted combination has to produce a correct program, also after an edit and rebuild."""
    build, outdir = rand_args(case)
    src, args, want = build(case["parts"])
    r = Run(sdk, src, args, setup=rand_dirs, proj=case["place"] or "proj")
    v = build_check(r, case, outdir, want)
    if not v and case["edit"]:
        src, args, want = build(gen.edited(case["parts"], case["edit"]))
        r.compile(src, args)
        v = {"rebuild-" + k: d for k, d in build_check(r, case, outdir, want).items()}
    r.close()
    return v


def describe(case):
    build, _ = rand_args(case)
    text = "cjc " + " ".join(build(case["parts"])[1]) + "   # " + ", ".join(p[1] for p in case["parts"])
    return text + (f"; directory {case['place']!r}" if case["place"] else "") + (f"; then {case['edit']} and rebuild" if case["edit"] else "") \
        + "".join(f"; fault {f}" for f in case["faults"])


def combo_sig(kind, case):
    where = "|directory" if case["place"] else ""
    return f"combo|{kind}|{case['kind']}|{' '.join(sorted(' '.join(o) for o in case['opts'])) or '(no options)'}{where}"


def rand_fault(sdk, case, base=None):
    """With faults: cjc may fail, but it must say so, clean up, and leave a tree in which the next build works."""
    build, outdir = rand_args(case)
    src, args, want = build(case["parts"])
    proj = case["place"] or "proj"
    base = base or clean_pair(sdk, src, args, proj, rand_dirs)[2]
    faults, killed = case["faults"], any(f[3][0] == "S" for f in case["faults"])
    r = Run(sdk, src, args, inject(faults), rand_dirs, proj)
    STATS["faults"] += 1
    if not (r.root / "hit").exists():
        STATS["unhit"] += 1
        r.close()
        return []
    word = {"E": "fail", "S": "signal", "W": "swap", "P": "partial"}
    tag = "+".join(f"{word[a[0]]}:{op}:{norm(key.replace(proj, 'proj', 1))}" for op, key, _, a in faults)
    res = basic_checks(r, tag, case, killed) + silent_failures(r, base, tag, case)
    if r.rc == 0 and not res:
        res += [finding(f"silent-failure|{tag}|{k}", d, case) for k, d in product_check(r, case, outdir, want).items()]
    if r.left and not base["left"] and not r.hang and not any(f[3][0] == "W" for f in faults):
        res.append(finding(f"temp-leftover|{next((SIGNAME[f[3]] for f in faults if f[3] in SIGNAME), 'fail')}", f"{tag}: {r.left}", case))
    if r.canary_ok and r.sources_ok and not r.hang:
        for x in r.left:  # leftovers are reported above; the next build starts with a clean TMPDIR
            shutil.rmtree(r.root / "tmp" / x, ignore_errors=True)
            (r.root / "tmp" / x).unlink(missing_ok=True) if (r.root / "tmp" / x).is_symlink() else None
        if case["edit"]:
            src, args, want = build(gen.edited(case["parts"], case["edit"]))
        rc = r.rc
        r.compile(src, args)
        for k, d in build_check(r, case, outdir, want).items():
            res.append(finding(f"bad-recovery|{tag}|{k}", f"the faulty build ended with rc={rc}; the next build without faults:\n{d}", case))
    r.close()
    return res


def rand_eval(sdk, case, base=None):
    if case["faults"]:
        return {x["sig"]: x["detail"] for x in rand_fault(sdk, case, base)}
    return {combo_sig(k, case): d for k, d in rand_clean(sdk, case).items() if k != "rejected"}


def simpler(case):
    """Variants with one thing removed, most useful first."""
    for i in range(len(case["faults"])):
        if len(case["faults"]) > 1:
            yield {**case, "faults": case["faults"][:i] + case["faults"][i + 1:]}
    for k in ("edit", "place"):
        if case[k]:
            yield {**case, k: None}
    for i in range(len(case["opts"])):
        yield {**case, "opts": case["opts"][:i] + case["opts"][i + 1:]}
    if case["files"] > 1:
        yield {**case, "files": 1}
    if len(case["parts"]) > 1:
        for i, p in enumerate(case["parts"]):
            if not (case["edit"] and case["edit"][1] == p[0]):
                yield {**case, "parts": case["parts"][:i] + case["parts"][i + 1:]}
    if case["kind"] != "exe" and not case["faults"]:
        yield {**case, "kind": "exe"}


def minimise(sdk, case, sig, end):
    """Smallest variant that still shows the problem. The signature of a combo names the remaining options."""
    want = sig.split("|")[1] if sig.startswith("combo|") else sig
    same = lambda s: s.split("|")[1] == want if s.startswith("combo|") else s == want or \
        ("+" in want and s.split("|")[0] == want.split("|")[0])

    def attempt(c):
        for _ in range(4 if want.startswith("crash") else 1):  # crashes on exit depend on thread timing
            g = {s: d for s, d in rand_eval(sdk, c).items() if same(s)}
            if g or time.time() > end:
                return g
        return {}
    got = attempt(case)
    if not got:
        return None
    again = True
    while again and time.time() < end:
        again = False
        for t in simpler(case):
            if time.time() > end:
                break
            g = attempt(t)
            if g:
                case, got, again = t, g, True
                break
    s, d = next(iter(got.items()))
    return finding(s, describe(case) + "\n" + d, case)


def covers(small, case):
    """case contains everything that is needed to trigger the already known problem small."""
    return all(o in case["opts"] for o in small["opts"]) and (small["kind"] == "exe" or small["kind"] == case["kind"]) \
        and bool(case["edit"]) >= bool(small["edit"]) and bool(case["place"]) >= bool(small["place"])


def run_rand(sdk, case, state):
    if "seed" not in case:  # a stored finding
        return [finding(s, d, case) for s, d in rand_eval(sdk, case).items()]
    rng = random.Random(case["seed"])
    known = load_known()
    small = state.setdefault("small", [(k["repro"], k["id"]) for k in known if k["suite"] == "rand" and "repro" in k and not k["repro"]["faults"]])
    done = state.setdefault("done", set())
    for _ in range(20):  # mostly avoid combinations that are known to fail, they hide everything else
        c = gen.config(rng, PLACES)
        if not any(covers(x, c) for x, _ in small) or rng.random() < 0.03:
            break
    STATS["configs"] += 1
    limit = min(time.time() + 45, state["end"] + 15)  # one configuration must not use up the whole budget
    res, clean = [], rand_clean(sdk, c)
    if "rejected" in clean:
        why = next((l for l in clean["rejected"].splitlines() if "error" in l), clean["rejected"][:100])
        STATS["rejected"].setdefault(re.sub(r"'[^']*'", "'..'", why)[:110], describe(c))
        return []
    for sig in [combo_sig(k, c) for k in clean]:
        x = minimise(sdk, c, sig, limit)
        if x is None:
            x = {**finding(f"combo|{sig.split('|')[1]}|(not reproducible)", describe(c), c)}
        else:
            small.append((x["repro"], None))
        res.append(x)
    if clean:
        return res
    build, _ = rand_args(c)
    src, args, _ = build(c["parts"])
    base = clean_pair(sdk, src, args, c["place"] or "proj", rand_dirs)[2]
    for _ in range(6):
        if base["rc"] or not base["calls"] or time.time() > state["end"]:
            break
        t = {**c, "faults": [gen.fault(rng, base["calls"]) for _ in range(rng.choice([1, 1, 2]))]}
        for sig, detail in rand_eval(sdk, t, base).items():
            if match(known, sig):
                res.append(finding(sig, detail, t))
            elif sig not in done and time.time() < limit:
                done.add(sig)
                x = minimise(sdk, t, sig, limit)
                if x:
                    done.add(x["sig"])
                res.append(x or finding(sig + "|(not reproducible)", describe(t) + "\n" + detail, t))
    return res


# ---------------------------------------------------------------- suite: root (writes uniquely named files in /)
def run_root(sdk, case, _):
    name = f"cjfuzz_{os.getpid()}_{case['check']}"
    if case["check"] == "output":
        target = Path("/", name)
        r = Run(sdk, {"main.cj": MAIN}, ["main.cj", "-o", str(target)])
        ok, what = r.rc == 0 and target.exists(), f"cjc -o /{name}"
    else:
        target = Path("/", name + ".cjo")
        lib = Run(sdk, {"l.cj": f"package {name}\npublic func f() {{}}\n"}, ["l.cj", "--output-type=staticlib"])
        shutil.copy(lib.work / (name + ".cjo"), target)
        r = Run(sdk, {"u.cj": f"import {name}.*\nmain() {{ f() }}\n"},
                ["u.cj", "--import-path", "/", "-L", str(lib.work), "-l" + name, "-o", "u"])
        ok, what = r.rc == 0, "cjc --import-path /"
        lib.close()
    target.unlink(missing_ok=True)
    r.close()
    return [] if ok else [finding(f"root-dir|{case['check']}", f"{what}: rc={r.rc}\n{r.out}", case)]


# ---------------------------------------------------------------- suite: unit
def unit_sig(binary, art):
    p = subprocess.run([binary, "-timeout=10", str(art)], capture_output=True, text=True, errors="replace", timeout=60)
    if p.returncode == 0:
        return None, ""
    m = re.search(r"^PROPERTY (\S+)", p.stderr, re.M)
    if m:
        return f"unit|{m[1]}", p.stderr[:300]
    kind = re.search(r"SUMMARY: (\S+ \S+)", p.stderr)
    where = re.search(r" in (Cangjie::[\w:]+)", p.stderr)
    return f"unit|{kind[1] if kind else 'crash'}|{where[1] if where else '?'}", p.stderr[:300]


def run_unit(seconds, jobs):
    binary = str(BUILD / "fuzz_fileutil")
    if not os.path.exists(binary):
        print("unit: skipped, build/fuzz_fileutil is missing (run setup.sh)")
        return [], False
    corpus = HERE / "corpus"
    corpus.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as t:
        subprocess.run([binary, f"-fork={jobs}", "-ignore_crashes=1", "-ignore_timeouts=1", "-timeout=10", "-max_len=300",
                        f"-max_total_time={max(5, int(seconds))}", f"-artifact_prefix={t}/", f"-dict={HERE}/unit/path.dict", str(corpus)],
                       cwd=t, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=seconds * 3 + 120)
        best = {}
        for art in sorted(Path(t).glob("*-*"), key=lambda p: p.stat().st_size)[:60]:
            sig, det = unit_sig(binary, art)
            if sig and sig not in best:
                best[sig] = finding(sig, det, {"suite": "unit", "input_hex": art.read_bytes().hex()})
    return list(best.values()), True


# ---------------------------------------------------------------- driver
def run_cjo(sdk, case, state):
    """Feed mutated .cjo files to cjc. Like rand: a seeded case is generated here; a stored finding is replayed as-is."""
    target = state.get("target") or state.setdefault("target", cjo.Target(sdk, BUILD, Run))
    end = state.get("end", time.time() + 30)
    if "seed" in case:
        case = cjo.generate(target, case["seed"])
    kind, key, out = target.execute(case)
    if not cjo.BAD(kind):
        return []
    seen = state.setdefault("seen", set())
    if (kind, key) in seen:  # the same crash site, reached by another mutation; keep only the first, minimised
        return []
    seen.add((kind, key))
    case = cjo.minimise(target, case, kind, key, min(time.time() + 25, end + 15))
    kind, key, out = target.execute(case)
    return [finding(cjo.signature(case, kind), cjo.describe_case(case) + "\n" + out[:400], case)]


def execute(sdk, case, cache):
    return {"fault": run_fault, "cli": run_cli, "root": run_root, "rand": run_rand, "cjo": run_cjo}[case["suite"]](sdk, case, cache.setdefault(case["suite"], {}))


def pool_run(sdk, cases, seconds, jobs, cache):
    """Run cases until exhausted or out of time. Returns findings and whether every case ran."""
    found, end, it, n, done_all = {}, time.time() + seconds, iter(cases), 0, False
    with cf.ThreadPoolExecutor(jobs) as ex:
        live = {}
        while True:
            while len(live) < jobs and time.time() < end and not done_all:
                c = next(it, None)
                if c is None:
                    done_all = True
                    break
                live[ex.submit(execute, sdk, c, cache)] = c
            if not live:
                break
            for f in cf.wait(live, return_when=cf.FIRST_COMPLETED)[0]:
                live.pop(f)
                n += 1
                for x in f.result():
                    found.setdefault(x["sig"], x)
    return list(found.values()), done_all, n


def retry(sdk, case, wanted, cache, tries, jobs):
    """Repeat a case until wanted(signature) holds. Runs in parallel: some crashes only show up under load."""
    done = 0
    with cf.ThreadPoolExecutor(jobs) as ex:
        while done < tries:
            n = 1 if done == 0 else jobs
            for fs in list(ex.map(lambda _: execute(sdk, case, cache), range(n))):
                done += 1
                for x in fs:
                    if wanted(x["sig"]):
                        return x, done
    return None, done


def load_known():
    return json.loads((HERE / "known_issues.json").read_text())


def match(known, sig):
    return next((k for k in known if re.search(k["match"], sig)), None)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cmd", choices=["run", "replay"])
    ap.add_argument("--sdk", type=Path, default=os.environ.get("CANGJIE_HOME") or BUILD / "sdk" / "cangjie")
    ap.add_argument("--suite", default="fault,cli,unit,rand", help="comma list of fault,cli,unit,rand,root,cjo")
    ap.add_argument("--time", type=int, default=600, help="total seconds, shared by the suites")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument("--seed", type=int, default=int(time.time()), help="cli and rand: same seed, same cases")
    ap.add_argument("--out", type=Path, default=HERE / "results")
    ap.add_argument("file", nargs="?", help="replay: results/<run>.json")
    ap.add_argument("--tries", type=int, default=30, help="attempts before an intermittent finding counts as gone")
    ap.add_argument("--sig", default="", help="replay: only signatures containing this text")
    a = ap.parse_args()
    sdk, cache = Path(a.sdk).resolve(), {}

    if a.cmd == "replay":
        bad = 0
        for x in json.loads(Path(a.file).read_text())["findings"]:
            if a.sig not in x["sig"]:
                continue
            c = x["repro"]
            sigs, tries = set(), 0
            if c["suite"] == "unit":
                with tempfile.NamedTemporaryFile() as t:
                    t.write(bytes.fromhex(c["input_hex"])); t.flush()
                    sigs = {unit_sig(str(BUILD / "fuzz_fileutil"), t.name)[0]}
            else:
                got, tries = retry(sdk, c, lambda sig: sig == x["sig"], cache, a.tries, a.jobs * 2)
                sigs = {got["sig"]} if got else set()
            ok = x["sig"] in sigs
            bad += ok
            print(("REPRODUCED " if ok else "gone       ") + x["sig"] + (f" ({tries} tries)" if tries > 1 else ""))
        return 1 if bad else 0

    suites = a.suite.split(",")
    if not (sdk / "bin" / "cjc").exists() or not (BUILD / "fi.so").exists():
        print("SDK or build/fi.so not found; run setup.sh first")
        return 2
    ver = Run(sdk, {}, ["-v"])
    version = ver.out.splitlines()[0]
    ver.close()
    print(version)
    findings, complete = [], {}
    weight = {"fault": 5, "cli": 3, "unit": 1.5, "rand": 8, "root": 0.5, "cjo": 8}
    for s in suites:
        t0, share = time.time(), a.time * weight[s] / sum(weight[x] for x in suites)
        if s == "unit":
            fs, ok = run_unit(share, a.jobs)
            n = "-"
        else:
            if s == "fault":
                # Baselines first: they define both the fault points and the expected outputs.
                with cf.ThreadPoolExecutor(a.jobs) as ex:
                    cache["fault"] = dict(zip(SCENARIOS, ex.map(lambda k: baseline(sdk, k), SCENARIOS)))
                cases = [c for k in SCENARIOS for c in fault_cases(cache["fault"][k], k)]
                random.Random(a.seed).shuffle(cases)
                print(f"fault: {len(cases)} cases planned", flush=True)
            elif s == "cli":
                cases = cli_cases(a.seed)
            elif s == "rand":
                cache["rand"] = {"end": t0 + share}
                cases = ({"suite": "rand", "seed": a.seed * 100000 + i} for i in range(10 ** 5))
            elif s == "cjo":
                try:
                    target = cjo.Target(sdk, BUILD, Run)
                    target.seed(sorted(cjo.cjo_seeds.SEEDS)[0])  # fail fast if schema/SDK mismatch or seeds break
                except BaseException as e:
                    print(f"cjo: skipped ({str(e).splitlines()[0][:200]})", flush=True)
                    complete[s] = False
                    continue
                cache["cjo"] = {"end": t0 + share, "target": target}
                cases = ({"suite": "cjo", "seed": a.seed * 100003 + i} for i in range(10 ** 5))
            else:
                cases = [{"suite": "root", "check": c} for c in ("output", "import")]
            fs, ok, n = pool_run(sdk, cases, share - (time.time() - t0), a.jobs, cache)
            if s == "cli":
                ok = n >= len(POSITIONS) * len(PIECES)  # the fixed matrix ran; random cases never end
            if s in ("rand", "cjo"):
                ok = n > 0  # never ends; known issues of these suites are checked through their repro
            for x in fs:  # confirm once more, so timing-dependent results are visible as such
                if s in ("rand", "cjo") and not match(load_known(), x["sig"]):
                    x["flaky"] = "(not reproducible)" in x["sig"]  # already confirmed while minimising
                    continue
                x["flaky"] = x["sig"] not in {y["sig"] for y in execute(sdk, x["repro"], cache)}
        complete[s] = ok
        findings += fs
        print(f"{s}: {n} cases, {len(fs)} findings, {time.time() - t0:.0f}s" + ("" if ok else " (INCOMPLETE: raise --time)")
              + (f", {len(MISSED)} faults not triggered" if s == "fault" and MISSED else ""), flush=True)

    known = load_known()
    for x in findings:
        k = match(known, x["sig"])
        x["known"] = k["id"] if k else None
    hit = {x["known"] for x in findings}
    for k in known:  # intermittent issues: retry the stored case before suggesting that it was fixed
        if k["id"] in hit or "repro" not in k or not complete.get(k["suite"]):
            continue
        got, n = retry(sdk, k["repro"], lambda sig: re.search(k["match"], sig), cache, a.tries, a.jobs * 2)
        if got:
            findings.append({**got, "known": k["id"], "flaky": n > 1})
            hit.add(k["id"])
    if "rand" in suites:
        md_rand = [f"rand: {STATS['configs']} configurations, {STATS['faults']} fault runs ({STATS['unhit']} not triggered), "
                   f"{len(STATS['rejected'])} kinds of rejected combinations"]
        print(md_rand[0], *(f"  {k}\n      {v}" for k, v in STATS["rejected"].items()), sep="\n")
    # A random run that misses an issue proves nothing; only the stored repro can tell.
    checked = lambda k: complete.get(k["suite"]) and (k["suite"] not in ("rand", "cjo") or "repro" in k)
    gone = [k for k in known if k["id"] not in hit and checked(k)]
    unchecked = [k for k in known if k["id"] not in hit and not checked(k)]
    new = [x for x in findings if not x["known"]]
    stamp = time.strftime("%Y%m%d-%H%M%S")
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / f"{stamp}.json").write_text(json.dumps({"version": version, "seed": a.seed, "complete": complete, "findings": findings},
                                                    ensure_ascii=False, indent=1))
    md = [f"# cjc fuzz {stamp}", "", version, f"seed {a.seed}; complete: {complete}", "", f"## NEW ({len(new)})"]
    for x in new:
        md += [f"- `{x['sig']}`{' (flaky)' if x.get('flaky') else ''}", *("  > " + l for l in x["detail"].splitlines()[:6])]
    md += ["", f"## KNOWN, still present ({len(hit - {None})})"]
    md += [f"- {k['id']} {k['title']} ({k['issue']}): {sum(x['known'] == k['id'] for x in findings)} hits"
           + (" (intermittent)" if any(x["known"] == k["id"] and x.get("flaky") for x in findings) else "") for k in known if k["id"] in hit]
    md += ["", f"## KNOWN, not seen this time ({len(gone)}) - check whether it was fixed"] + [f"- {k['id']} {k['title']} ({k['issue']})" for k in gone]
    if unchecked:
        md += ["", f"## KNOWN, not checked ({len(unchecked)})"] + [f"- {k['id']} {k['title']}: suite {k['suite']} did not run to the end{' (no repro stored)' if k['suite'] in ('rand', 'cjo') and 'repro' not in k else ''}" for k in unchecked]
    text = "\n".join(md) + "\n"
    (a.out / f"{stamp}.md").write_text(text)
    print("\n" + text + f"\nreport: {a.out / (stamp + '.md')}")
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
