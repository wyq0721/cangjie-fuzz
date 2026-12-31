#!/usr/bin/env python3
"""fetch.py sdk|src : put the latest Linux x64 nightly SDK / the compiler sources needed by unit/ under build/."""
import concurrent.futures as cf, json, os, re, shutil, sys, tarfile, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

API = "https://api.gitcode.com/api/v5/repos/Cangjie/"
BUILD = Path(__file__).resolve().parent / "build"
SEEDS = ["src/Utils/FileUtil.cpp", "src/Driver/ResponseFilePolicy.cpp"]


def get(url, api=True):
    req = urllib.request.Request(url)
    if api and os.environ.get("GC_TOKEN"):
        req.add_unredirected_header("Authorization", "Bearer " + os.environ["GC_TOKEN"])
    for i in range(8):
        try:
            return urllib.request.urlopen(req, timeout=60)
        except urllib.error.HTTPError as e:
            if e.code not in (418, 429, 500, 502, 503, 504) or i == 7:
                raise
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            if i == 7:
                raise
        time.sleep(3 * (i + 1))


def sdk():
    pat = re.compile(r"cangjie-sdk-linux-x64-[\d.]+-alpha\.\d+\.tar\.gz")
    rel = sorted(json.load(get(API + "nightly_build/releases?per_page=100")), key=lambda r: r["tag_name"], reverse=True)
    tag, url = next((r["tag_name"], a["browser_download_url"]) for r in rel for a in r.get("assets", []) if pat.fullmatch(a["name"]))
    dest, stamp = BUILD / "sdk", BUILD / "sdk.version"
    if stamp.exists() and stamp.read_text() == tag and (dest / "cangjie").exists():
        print("sdk: already", tag)
        return
    new, tgz = BUILD / "sdk.new", BUILD / "sdk.tar.gz"
    shutil.rmtree(new, ignore_errors=True)
    for i in range(5):
        try:
            with get(url, api=False) as r, open(tgz, "wb") as f:
                shutil.copyfileobj(r, f, 1 << 20)
            with tarfile.open(tgz) as t:
                t.extractall(new, filter="tar")
            break
        except (OSError, EOFError, tarfile.TarError):
            if i == 4:
                raise
    tgz.unlink()
    if dest.is_symlink():
        dest.unlink()
    shutil.rmtree(dest, ignore_errors=True)
    new.rename(dest)
    stamp.write_text(tag)
    print("sdk:", tag)


def src():
    repo = API + "cangjie_compiler/"
    sha = json.load(get(repo + "branches/main"))["commit"]["id"]
    dest, stamp = BUILD / "src", BUILD / "src.version"
    if stamp.exists() and stamp.read_text() == sha:
        print("src: already", sha[:12])
        return
    shutil.rmtree(dest, ignore_errors=True)
    names = set(json.load(get(repo + "file_list?ref_name=" + sha)))

    def one(f):
        data = get(repo + "raw/" + urllib.parse.quote(f) + "?ref=" + sha).read()
        p = dest / f
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        incs = re.findall(r'#\s*include\s+"([^"]+)"', data.decode("utf-8", "replace"))
        near = os.path.dirname(f)
        cands = [(("include/" + i), os.path.normpath(near + "/" + i), "src/" + i) for i in incs]
        return {next(c for c in cs if c in names) for cs in cands if any(c in names for c in cs)}
    todo, seen = set(SEEDS), set()
    with cf.ThreadPoolExecutor(3) as ex:  # the API rejects higher concurrency
        while todo:
            seen |= todo
            todo = set().union(*ex.map(one, sorted(todo))) - seen
    # The .cjo FlatBuffers schema, needed by the cjo suite. Vendored copy in schema/ is the offline fallback.
    try:
        fbs = get(repo + "raw/schema/CjoFormat.fbs?ref=" + sha).read()
        (BUILD / "schema").mkdir(parents=True, exist_ok=True)
        (BUILD / "schema" / "CjoFormat.fbs").write_bytes(fbs)
    except Exception as e:
        print("src: could not fetch schema/CjoFormat.fbs:", e)
    stamp.write_text(sha)
    print(f"src: {sha[:12]}, {len(seen)} files")


BUILD.mkdir(exist_ok=True)
{"sdk": sdk, "src": src}[sys.argv[1]]()
