#!/usr/bin/env bash
# Builds the libFuzzer harnesses with ASan and UBSan and runs each of them.
#
#   scripts/fuzz.sh [seconds per harness, default 30]
#
# Needs Clang; CC and CXX override the compiler names. The corpus of each
# harness is kept in build/fuzz/corpus, so a later run continues from it.
set -euo pipefail
cd "$(dirname "$0")/.."

seconds="${1:-30}"
build=build/fuzz

python scripts/fetch_secp256k1.py
CC="${CC:-clang}" CXX="${CXX:-clang++}" cmake -S . -B "$build" -G Ninja \
    -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DPYSP_BUILD_FUZZERS=ON \
    -DPYSP_SANITIZE=fuzzer-no-link,address,undefined
cmake --build "$build"

for harness in decode_address extract_input_key match_secret_key p2pkh_script_sig scan_outputs \
    taproot_witness; do
    mkdir -p "$build/corpus/$harness"
    "$build/fuzz/fuzz_$harness" -max_total_time="$seconds" -max_len=4096 -print_final_stats=1 \
        "$build/corpus/$harness"
done
