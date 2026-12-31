#!/usr/bin/env bash
set -euo pipefail

base_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
build_dir="$base_dir/build"

cmake -S "$base_dir" -B "$build_dir" \
    -DCRYPTO_OPENSSL=ON -DCRYPTO_LIBGCRYPT=OFF \
    -DKEY_INTERNAL=ON -DKEY_FILE=ON -DMC_INTERNAL=ON \
    -DSA_INTERNAL=ON -DSA_FILE=ON -DMULTITHREADED=ON \
    -DTEST=ON -DDEBUG=ON -DCODECOV=ON "$@"
cmake --build "$build_dir"
cd "$build_dir"
ctest --output-on-failure
