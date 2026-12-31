#!/bin/bash
# setup.sh [--sdk DIR] [--src DIR]   without options: latest nightly SDK and main sources from GitCode
set -eu
cd "$(dirname "$0")"; mkdir -p build; sdk=; src=
while [ $# -gt 0 ]; do case $1 in --sdk) sdk=$(realpath "$2");; --src) src=$(realpath "$2");; *) echo "unknown option $1"; exit 2;; esac; shift 2; done
for t in gcc clang++ python3; do command -v $t >/dev/null || { echo "missing tool: $t"; exit 2; }; done
gcc -O1 -Wall -shared -fPIC -o build/fi.so hooks/fi.c -ldl -lpthread
gcc -O1 -w -shared -fPIC -o build/crash.so hooks/crash.c -ldl -lpthread
if [ -n "$sdk" ]; then [ -L build/sdk ] || rm -rf build/sdk; rm -f build/sdk build/sdk.version; mkdir build/sdk; ln -s "$sdk" build/sdk/cangjie
else python3 fetch.py sdk & p1=$!; fi
if [ -z "$src" ]; then python3 fetch.py src; src=build/src; fi
[ -z "${p1:-}" ] || wait "$p1"
./unit/build.sh "$src" build/fuzz_fileutil || { echo "unit target failed to build (needs clang with libclang-rt; stubs.cpp may need an update)"; rm -f build/fuzz_fileutil; exit 2; }
mkdir -p build/schema
if [ -f build/src/schema/CjoFormat.fbs ]; then cp build/src/schema/CjoFormat.fbs build/schema/CjoFormat.fbs
elif [ ! -f build/schema/CjoFormat.fbs ]; then cp schema/CjoFormat.fbs build/schema/CjoFormat.fbs; fi
echo "setup done"
