#!/usr/bin/env bash
# Line coverage of the C++ core by the C++ tests, measured with gcov and gcovr.
#
#   scripts/coverage.sh
#
# Needs GCC and gcovr (pinned in requirements-dev.txt). Fails below 95 percent.
# CONTRIBUTING.md explains the lines the tests cannot reach.
set -euo pipefail
cd "$(dirname "$0")/.."

build=build/coverage
python scripts/fetch_secp256k1.py
cmake -S . -B "$build" -DCMAKE_BUILD_TYPE=Debug -DPYSP_COVERAGE=ON -DPYSP_BUILD_TESTS=ON
cmake --build "$build" --parallel
find "$build" -name '*.gcda' -delete
ctest --test-dir "$build" --output-on-failure
gcovr --root . --filter 'src/core/' --txt-metric line --fail-under-line 95 "$build"
