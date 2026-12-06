#!/usr/bin/env bash
# Runs the Python test suite against a build with AddressSanitizer,
# UndefinedBehaviorSanitizer and leak checking.
#
#   scripts/sanitize.sh [pytest arguments]
#
# Linux and GCC only. The build goes into its own virtual environment in
# build/sanitize, so the one you work in keeps its normal build. The
# interpreter is not instrumented, so the sanitizer runtimes are preloaded, and
# Python allocates with malloc so that LeakSanitizer sees every object.
# tools/check_sanitizer_reports.py then reads the reports of every process.
set -euo pipefail
cd "$(dirname "$0")/.."

root=build/sanitize
reports="$PWD/$root/reports"
python=python3
command -v "$python" >/dev/null || python=python

"$python" -m venv --clear "$root/venv"
"$root/venv/bin/python" -m pip install --quiet -r requirements-test.txt \
    "$(grep '^scikit-build-core==' requirements-dev.txt)"
"$root/venv/bin/python" -m pip install --quiet --no-build-isolation --no-deps . \
    -Cbuild-dir="$root/build" \
    -Ccmake.define.PYSP_WERROR=ON \
    -Ccmake.define.PYSP_SANITIZE=address,undefined
"$root/venv/bin/python" scripts/fetch_vectors.py

rm -rf "$reports"
mkdir -p "$reports"
status=0
LD_PRELOAD="$(gcc -print-file-name=libasan.so) $(gcc -print-file-name=libubsan.so)" \
    PYTHONMALLOC=malloc \
    ASAN_OPTIONS="detect_leaks=1:log_path=$reports/asan" \
    LSAN_OPTIONS=exitcode=0 \
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1:log_path=$reports/ubsan" \
    "$root/venv/bin/python" -m pytest -p no:cacheprovider "$@" || status=$?
"$root/venv/bin/python" tools/check_sanitizer_reports.py "$reports" || status=1
exit "$status"
