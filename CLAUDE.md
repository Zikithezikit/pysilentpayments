# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

@AGENTS.md

## What this is

pysilentpayments: a Python package for Bitcoin Silent Payments (BIP-352). libsecp256k1's `silentpayments` module does the cryptography; a C++20 core wraps it, nanobind binds it, and a Python package adds validation and types. Built with scikit-build-core and CMake. Python 3.12 and newer: one stable-ABI wheel (`cp312-abi3`) per platform, plus wheels for free-threaded 3.14 and 3.15. No runtime dependencies. MIT OR Apache-2.0. The version lives in `pyproject.toml` only and is compiled into the extension (`pysilentpayments.__version__`).

## Commands

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

scripts/check.sh                # the full gate; every commit must pass it
python scripts/fetch_secp256k1.py   # libsecp256k1 sources into extern/secp256k1 (the build does this too)
python scripts/fetch_vectors.py     # BIP-352 vectors and reference.py into tests/vectors/external (the gate does this too)

pip install --no-build-isolation --no-deps . -Cbuild-dir=build/check \
    -Ccmake.define.PYSP_WERROR=ON -Ccmake.define.PYSP_BUILD_TESTS=ON   # build and install
ctest --test-dir build/check --output-on-failure    # C++ tests (doctest)
pytest                                              # Python tests, 100% line and branch coverage required
pytest -m "not slow"                                # without the 76-second run of the reference on the K_max vector
pytest tests/test_package.py::test_k_max_is_the_bip_352_group_limit

python tools/check_power_of_ten.py                  # the CODING_STANDARD.md checks
python -m nanobind.stubgen -q -m pysilentpayments._native -o src/pysilentpayments/_native.pyi

cmake -S . -B build/secp256k1 -DCMAKE_BUILD_TYPE=Release -DPYSP_SECP256K1_TESTS=ON
cmake --build build/secp256k1 && ctest --test-dir build/secp256k1 -j8   # libsecp256k1's own tests
```

The gate needs clang-format and clang-tidy 21 and cppcheck 2.19 on the PATH (`CLANG_FORMAT` and `CLANG_TIDY` override the binary names). pytest measures coverage of the installed package, so rebuild after a change to C++ or to `src/pysilentpayments/`. Running one test file alone fails the coverage threshold; add `--no-cov`.

## Architecture

Three layers, each allowed to do less than the one above:

1. **Core `src/core/`**: a static library, C++20, no exceptions, no RTTI, no allocation, every function `noexcept`, failures as `sp::Status`. `secp.cpp` is the only file that calls libsecp256k1; it owns the one context, created and randomized at import by `context_init()`, and the illegal-argument callback with its counter. `secure.hpp` has `SecretBytes<N>` and `secure_wipe`; `os_random.cpp` wraps `getentropy` / `BCryptGenRandom`; `limits.hpp` holds the named bounds.
2. **Binding `src/bindings/module.cpp`**: the nanobind module `pysilentpayments._native`. The only C++ that touches Python or throws.
3. **Python `src/pysilentpayments/`**: the public API. `_native.pyi` is the generated stub and ships with `py.typed`.

libsecp256k1 is not a submodule: this repository uses SHA-256 object names and git cannot add a SHA-1 submodule to it. `extern/secp256k1.json` pins the tag and commit, `scripts/fetch_secp256k1.py` fetches that commit into `extern/secp256k1/` (git-ignored), CMake refuses a tree at another commit, and the sdist carries the sources. `cmake/Secp256k1.cmake` builds it static with hidden symbols and only the `silentpayments`, `extrakeys` and `ecdh` modules.

Vectors and oracle: `tests/vectors/manifest.json` pins the bitcoin/bips commit and a SHA-256 for the vector file, `reference.py`, its helper modules and the vendored `secp256k1lab`. `tests/bip352.py` checks the hashes and gives tests `load_vectors()` and `load_reference()`; a missing or changed file is an error, never a skip. `tests/test_reference.py` runs the unmodified reference on each of the 31 vector cases in a subprocess. The reference is pure Python (about 3 ms per point multiplication on the development machine), so keep Hypothesis example counts low in differential tests.

CMake options: `PYSP_WERROR`, `PYSP_BUILD_TESTS`, `PYSP_SECP256K1_TESTS`, `PYSP_SANITIZE`, `PYSP_COVERAGE`, `PYSP_BUILD_FUZZERS`. The binding is built only under scikit-build-core (`SKBUILD`).

## Repo state

- GitHub `Zikithezikit/pysilentpayments`. The default branch is `main`. **Work happens on `dev`**: branch from it as `<type>/<issue>-<short-name>` and open PRs against it, never `main`.
- 1.0.0 is tracked in issue #1 (milestone `1.0.0`). The work packages are its sub-issues, #2 to #13, with "blocked by" links in order: #2 preflight (closed; it records the facts checked against primary sources), #3 scaffold, #4 vectors and reference oracle, #5 addresses and labels, #6 inputs, #7 sending, #8 receiving, #9 light client, #10 API, types and docs, #11 hardening, #12 release pipeline, #13 post-release checks.
- Pins: BIP-352 at bitcoin/bips commit `e8603368af23ae185eb81500923fa23421d650c8`; libsecp256k1 v0.8.0, commit `6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d`; nanobind 3.1.0; scikit-build-core 1.1.2; cibuildwheel 4.3.5.
- State: #3 (scaffold, PR #14) is merged. #4 (vectors and oracle) is in progress. The package builds, imports and exposes `K_MAX` and `__version__`; there is no protocol code yet. Nothing is released and the name is not yet registered on PyPI.
- `main` and `dev` are protected: a pull request is required, with the checks `CI passed`, `gate`, `CodeQL (c-cpp)`, `CodeQL (python)`, `CodeQL (actions)`, `zizmor` and `pip-audit`; no force pushes, admins included.
- CI builds the wheels from the sdist with cibuildwheel on six runners (Linux x86_64 and aarch64 for manylinux and musllinux, macOS x86_64 and arm64, Windows x64 and arm64). The Windows build links the MSVC runtime statically.
- Private vulnerability reporting is enabled.
- Commit style is Conventional Commits.
