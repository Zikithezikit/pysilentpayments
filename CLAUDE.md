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
CC=clang-21 CXX=clang++-21 scripts/fuzz.sh 30       # build the libFuzzer harnesses, run each for 30 s
scripts/sanitize.sh                                 # the Python tests under ASan, UBSan and leak checking (CI)
scripts/coverage.sh                                 # line coverage of the C++ core, at least 95% (CI; needs gcovr)
python tools/benchmark.py --worst-case              # timings against reference.py; docs/benchmarks.md has one run
python -m nanobind.stubgen -q -m pysilentpayments._native -o src/pysilentpayments/_native.pyi

cmake -S . -B build/secp256k1 -DCMAKE_BUILD_TYPE=Release -DPYSP_SECP256K1_TESTS=ON
cmake --build build/secp256k1 && ctest --test-dir build/secp256k1 -j8   # libsecp256k1's own tests
```

The gate needs clang-format and clang-tidy 21 and cppcheck 2.19 on the PATH (`CLANG_FORMAT` and `CLANG_TIDY` override the binary names). pytest measures coverage of the installed package, so rebuild after a change to C++ or to `src/pysilentpayments/`. Running one test file alone fails the coverage threshold; add `--no-cov`.

## Architecture

Three layers, each allowed to do less than the one above:

1. **Core `src/core/`**: a static library, C++20, no exceptions, no RTTI, no allocation, every function `noexcept`, failures as `sp::Status`. `secp.cpp` is the only file that calls libsecp256k1; it owns the one context, created and randomized at import by `context_init()`, and the illegal-argument callback with its counter. Library calls run under a `CallGuard`, and every return under one goes through `guard.outcome()`, so a call during which the callback fired fails with `Status::Internal` whatever the library returned. `secure.hpp` has `SecretBytes<N>` and `secure_wipe`; `os_random.cpp` wraps `getentropy` / `BCryptGenRandom`; `limits.hpp` holds the named bounds. `bech32m.cpp` and `address.cpp` are the address codec, written here because libsecp256k1 has none; `inputs.cpp` finds the public key of a transaction input, and for a sender checks that a secret key belongs to the scriptPubKey its input spends (`match_secret_key`); `hash160.cpp` is the HASH160 both need for P2PKH, P2WPKH and P2SH-P2WPKH (SHA-256 and RIPEMD-160 for one block, since the library exports neither); `keys.hpp`, `labels.hpp`, `sender.hpp`, `receiver.hpp` and `light_client.hpp` declare what `secp.cpp` implements. The light-client helpers use only public libsecp256k1 functions (`ec_pubkey_combine`, `tagged_sha256`, `ec_pubkey_tweak_mul`, and `secp256k1_ecdh` with a hash function that returns the compressed point, for the scan key); replace them with the library's own once bitcoin-core/secp256k1#1912 is released. `create_outputs` and `scan_outputs` get their working memory from the caller: `sender_scratch_size()` and `scan_scratch_size()` say how much, `secp.cpp` lays the library's argument arrays out in it and wipes it before it returns. `scan_outputs` checks every label tweak itself before the library sees it (see the v0.8.0 note below), and looks labels up by binary search, so `_receiving.py` sorts them first. The density rule (two checks per function) is enforced for the core now that it has more than 20 functions: write a check as a guard clause or a `static_assert`, which is what `tools/check_power_of_ten.py` counts. The binding has 24 functions at 2.08 checks each.
2. **Binding `src/bindings/module.cpp`**: the nanobind module `pysilentpayments._native`. The only C++ that touches Python or throws. `describe()` maps each `sp::Status` to an exception class of `_errors.py` and a message without values.
3. **Python `src/pysilentpayments/`**: the public API. `_native.pyi` is the generated stub and ships with `py.typed`. One private module per topic (`_address.py`, `_labels.py`), `_errors.py` for the exception hierarchy under `SilentPaymentsError`, `_validation.py` for the `require_*` argument checks; `raw.py` re-exports the bytes-level functions and `__init__.py` the rest of the public names. The typed layer sits on the bytes-level functions: `Secret` (`_secret.py`), `Outpoint`, `TxInput` and `Transaction` (`_transaction.py`), `SilentPaymentAddress` (`_address.py`), `SenderInput` and the typed `create_outputs` (`_sender.py`, which uses the binding's `match_secret_key`), `Receiver` and `FoundOutput` (`_receiver.py`). They are frozen slotted dataclasses that validate in `__post_init__`; anything holding a `Secret` can be neither pickled nor shown. `examples/quickstart.py` is the README's Python code, block for block: `tests/test_docs.py` runs it and compares it with the README, and the gate's mypy checks it. `docs/api.md` describes every public name, which the same test checks.

libsecp256k1 is not a submodule: this repository uses SHA-256 object names and git cannot add a SHA-1 submodule to it. `extern/secp256k1.json` pins the tag and commit, `scripts/fetch_secp256k1.py` fetches that commit into `extern/secp256k1/` (git-ignored), CMake refuses a tree at another commit, and the sdist carries the sources. `cmake/Secp256k1.cmake` builds it static with hidden symbols and only the `silentpayments`, `extrakeys` and `ecdh` modules.

Vectors and oracle: `tests/vectors/manifest.json` pins the bitcoin/bips commit and a SHA-256 for the vector file, `reference.py`, its helper modules and the vendored `secp256k1lab`. `tests/bip352.py` checks the hashes and gives tests `load_vectors()` and `load_reference()`; a missing or changed file is an error, never a skip. `tests/test_reference.py` runs the unmodified reference on each of the 31 vector cases in a subprocess. The reference is pure Python (about 3 ms per point multiplication on the development machine), so keep Hypothesis example counts low in differential tests.

Fuzzing: `fuzz/` has one libFuzzer harness per parser (`decode_address`, `extract_input_key`, `p2pkh_script_sig`, `taproot_witness`), one for `match_secret_key` (scripts built from the key must match with the right kind and stop matching when a byte changes; raw scripts) and one for scanning (`scan_outputs`: a sender-to-receiver round trip, and raw arguments), each with properties it checks, not only "does not crash". They build only with Clang and `PYSP_BUILD_FUZZERS=ON`; the gate does not run them, CI runs each for 60 s, and a release needs 30 minutes each. `fuzz/` is not in the sdist.

CMake options: `PYSP_WERROR`, `PYSP_BUILD_TESTS`, `PYSP_SECP256K1_TESTS`, `PYSP_SANITIZE`, `PYSP_COVERAGE`, `PYSP_BUILD_FUZZERS`. The binding is built only under scikit-build-core (`SKBUILD`).

## Repo state

- GitHub `Zikithezikit/pysilentpayments`. The default branch is `main`. **Work happens on `dev`**: branch from it as `<type>/<issue>-<short-name>` and open PRs against it, never `main`.
- 1.0.0 is tracked in issue #1 (milestone `1.0.0`). The work packages are its sub-issues, #2 to #13, with "blocked by" links in order: #2 preflight (closed; it records the facts checked against primary sources), #3 scaffold, #4 vectors and reference oracle, #5 addresses and labels, #6 inputs, #7 sending, #8 receiving, #9 light client, #10 API, types and docs, #11 hardening, #12 release pipeline, #13 post-release checks.
- Pins: BIP-352 at bitcoin/bips commit `e8603368af23ae185eb81500923fa23421d650c8`; libsecp256k1 v0.8.0, commit `6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d`; nanobind 3.1.0; scikit-build-core 1.1.2; cibuildwheel 4.3.5.
- State: 1.0.0 is released (2026-12-07): tag `v1.0.0` on the `main` merge commit 5adb7f4, on PyPI with 24 wheels and the sdist, each with a PEP 740 attestation, and a GitHub release with `SHA256SUMS` and the build provenance. #1 to #13 are closed. It went straight to PyPI without a release candidate (the maintainer's decision); only the PyPI Trusted Publisher is set up, none on TestPyPI, so a pre-release tag would fail at the upload. The bytes-level API is in `pysilentpayments.raw`: `create_public_key`, `encode_address`, `decode_address`, `create_label`, `create_labeled_spend_pubkey`, `extract_input_pubkey`, `spends_future_segwit`, `create_outputs`, `scan_outputs`, `create_tweak_data`, `create_candidate_outputs`. The raw `create_outputs` and `scan_outputs` do not see scripts; the typed `create_outputs` refuses, and `Receiver.scan` skips, a transaction that spends a SegWit version above 1. The next release needs a new version in `pyproject.toml` and its own CHANGELOG section.
- `-mbranch-protection=standard` is off on Apple targets (`cmake/Hardening.cmake`): with Apple Clang 21 on arm64 an exception thrown through code built with it is not caught and the process aborts. Found in PR #16.
- libsecp256k1 v0.8.0 reduces a label tweak from the lookup callback modulo the group order without complaint (upstream changed that after the release, in bitcoin-core/secp256k1#1974), so `scan_outputs` checks label tweaks before the library sees them. Keep that check when the pin moves.
- libsecp256k1 v0.8.0's scan starts from the first output again for every k, outputs already found included, and with labels computes two label candidates per output it passes. A transaction of 23255 taproot outputs whose last 2323 pay a receiver with a label takes 42 s to scan (`docs/benchmarks.md`); `SECURITY.md` tells wallets not to let one transaction hold up the others.
- `main` and `dev` are protected: a pull request is required, with the checks `CI passed`, `gate`, `CodeQL (c-cpp)`, `CodeQL (python)`, `CodeQL (actions)`, `zizmor` and `pip-audit`; no force pushes, admins included.
- CI builds the wheels from the sdist with cibuildwheel on six runners (Linux x86_64 and aarch64 for manylinux and musllinux, macOS x86_64 and arm64, Windows x64 and arm64): 24 wheels, `cp312-abi3`, `cp314t` and `cp315t` for each of eight platforms. The Windows build links the MSVC runtime statically. The sdist and wheel jobs are in `build.yml`, a reusable workflow that `ci.yml` and `release.yml` call with the self-repository syntax (`uses: $/.github/workflows/build.yml`).
- Releases: CONTRIBUTING.md, "Releasing". A `v*` tag on `main` runs `release.yml`: `scripts/release_notes.py` checks the tag against the version and takes the notes from the `## <version> - <date>` section of CHANGELOG.md, `scripts/check_dists.py` checks for the sdist and all 24 wheels, `actions/attest` signs the build provenance, `gh release create` makes the GitHub release, then a pre-release tag goes to TestPyPI and a final tag to PyPI through Trusted Publishing (PEP 740 attestations by default). The upload jobs must stay in `release.yml`: Trusted Publishing does not work from a reusable workflow. The GitHub environments `testpypi` and `pypi` accept only `v*` tags. Merge `dev` into `main` with a merge commit, never a rebase merge, which would give `main` copies of the commits under other hashes.
- Private vulnerability reporting is enabled.
- Commit style is Conventional Commits.
