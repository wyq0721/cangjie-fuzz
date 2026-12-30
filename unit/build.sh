#!/bin/bash
# build.sh <cangjie_compiler checkout> <output binary>
set -eu
here=$(cd "$(dirname "$0")" && pwd); src=$1; out=$2
flags="-std=c++17 -g -O1 -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -DCANGJIE_CODEGEN_CJNATIVE_BACKEND -I$src/include -I$src/src"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; pids=()
for f in "$here/fuzz_fileutil.cpp" "$here/stubs.cpp" "$src/src/Utils/FileUtil.cpp" "$src/src/Driver/ResponseFilePolicy.cpp"; do
  clang++ $flags -c "$f" -o "$tmp/$(basename "$f").o" & pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
clang++ $flags "$tmp"/*.o -o "$out"
