#!/usr/bin/env bash
# The gate every commit must pass. Run it from the project's virtualenv, which
# holds requirements-dev.txt. To check each commit of a branch:
#   git rebase --exec scripts/check.sh dev
# CLANG_FORMAT and CLANG_TIDY name the LLVM 21 binaries where the plain names
# are another version.
set -euo pipefail
cd "$(dirname "$0")/.."

python scripts/fetch_secp256k1.py
# External vectors and the BIP reference (never committed). The script arrives
# with the vector infrastructure; older commits do not have it.
if [ -f scripts/fetch_vectors.py ]; then python scripts/fetch_vectors.py; fi

# Tracked files and new files that are not ignored.
list_files() { git ls-files --cached --others --exclude-standard "$@"; }

ruff check .
ruff format --check .
list_files '*.cpp' '*.hpp' | xargs "${CLANG_FORMAT:-clang-format}" --dry-run --Werror
python tools/check_power_of_ten.py

# One build serves the C++ tests, the analyzers and the Python tests.
python -m pip install --quiet --no-build-isolation --no-deps . \
    -Cbuild-dir=build/check \
    -Ccmake.define.PYSP_WERROR=ON \
    -Ccmake.define.PYSP_BUILD_TESTS=ON
ctest --test-dir build/check --output-on-failure

list_files 'src/*.cpp' | xargs "${CLANG_TIDY:-clang-tidy}" -p build/check --quiet
cppcheck --quiet --error-exitcode=1 --std=c++20 --inline-suppr \
    --enable=warning,style,performance,portability \
    --suppress=missingIncludeSystem \
    -I src src/core src/bindings

python -m mypy
python -m pytest
