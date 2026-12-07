# Contributing to pysilentpayments

pysilentpayments is a Python package for Bitcoin Silent Payments (BIP-352).
libsecp256k1's `silentpayments` module does the cryptography. This repository
wraps it in a small C++20 core, binds that to Python with nanobind, and adds a
typed Python API. This file covers how to work on the repository; `AGENTS.md`
has the full rules and `CODING_STANDARD.md` the coding standard.

## Development setup

You need Python 3.12 or newer, a C++20 compiler, CMake 3.25 or newer, and git.
The gate also needs clang-format and clang-tidy from LLVM 21 and cppcheck 2.19.

```bash
git clone https://github.com/Zikithezikit/pysilentpayments
cd pysilentpayments
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

libsecp256k1 is not committed and is not a submodule. The build fetches the
commit pinned in `extern/secp256k1.json` into `extern/secp256k1/`; run
`python scripts/fetch_secp256k1.py` to do it by hand.

## Build and test

```bash
scripts/check.sh
```

That is the gate for every commit: ruff, clang-format, the coding-standard
checker, a build with warnings as errors, the C++ tests, clang-tidy, cppcheck,
mypy and pytest. CI runs the same script, and the tests again on Linux, macOS
and Windows.

The steps on their own:

```bash
pip install --no-build-isolation --no-deps . -Cbuild-dir=build/check \
    -Ccmake.define.PYSP_WERROR=ON -Ccmake.define.PYSP_BUILD_TESTS=ON
ctest --test-dir build/check --output-on-failure   # C++ tests
pytest                                             # Python tests
```

pytest runs against the installed package, so install again after a change.

Two more checks run in CI but not in the gate, because they need a build of
their own:

```bash
scripts/sanitize.sh     # the Python tests under ASan, UBSan and LeakSanitizer
scripts/coverage.sh     # line coverage of the C++ core, at least 95 percent
```

`scripts/sanitize.sh` works on Linux with GCC. It builds the extension with
the sanitizers into its own virtual environment under `build/sanitize`,
preloads the sanitizer runtimes into Python, and runs pytest with Python's
allocator switched to malloc. `tools/check_sanitizer_reports.py` then fails
the run on any sanitizer error and on any leak whose stack passes through the
extension, except the strings CPython interns while it imports the module and
never frees. Leaks of the interpreter itself are not ours and are ignored.

`scripts/coverage.sh` needs GCC and gcovr. The C++ tests cannot reach every
line of the core, and the lines they miss are of these kinds:

- a failed call to a libsecp256k1 function that its header documents as
  "Returns: 1 always", or that fails only for arguments our checks have
  already refused;
- `CallGuard::clean()` failing, which happens only if the library reported an
  illegal argument, that is, if a check of ours is missing;
- a hash that is not a valid scalar, or another event the headers call
  negligible;
- the operating system failing to give random bytes;
- a null pointer in a callback that we hand to the library, which it never
  passes;
- a check that a helper repeats from its only caller, or of a result whose
  bound the library documents, such as the number of outputs a scan finds;
- the setup of the context at import, where the library cannot fail with our
  arguments, and the check that the illegal-argument callback is in place.

A new line of the core that the tests cannot reach has to be one of these, or
gets a test.

## Branching and PRs

Development happens on `dev`. `main` is the default branch and holds releases.

- Branch from `dev` as `<type>/<issue>-<short-name>` (e.g.
  `fix/49-label-range`), where `<type>` is the Conventional Commits type.
- Open every PR against `dev`.
- One issue (or less) per PR.
- PRs are rebase-merged, so the reviewed commits land unchanged. Every commit
  in a PR must pass the gate on its own, not just the tip.

## Commits

- Conventional Commits: `feat:`, `fix:`, `security:`, `test:`, `docs:`,
  `ci:`, `build:`.
- Never push directly to `main` or `dev`. Force-push only your own topic
  branch (`git push --force-with-lease`).
- Keep refactors separate from behavior changes.
- Fix code in the commit that introduced it. When review or CI finds a
  problem, make a fixup commit and fold it in:

  ```bash
  git commit --fixup=<sha-of-commit-being-fixed>
  GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash dev
  git push --force-with-lease
  ```

- Rebase onto the latest `dev` instead of merging `dev` into your branch.
- To check every commit of the branch:

  ```bash
  git rebase --exec scripts/check.sh dev
  ```

## Code rules (the short list)

- BIP-352 and the libsecp256k1 headers are the specification. Name the step
  of the BIP in a comment where the code implements it.
- Never weaken a check to make it pass: no loosened assertion, skipped vector
  or disabled lint.
- No runtime dependencies, and no cryptography of our own where libsecp256k1
  provides it.
- The core does not allocate, throw or loop without a bound. See
  `CODING_STANDARD.md`.
- Secret keys and values derived from them live in `sp::SecretBytes` and are
  wiped on every path. They never appear in an exception, a log line or a
  `repr`.
- Validate every argument at the Python boundary and raise a typed error.

## Test vectors

The official BIP-352 vectors and the BIP's reference implementation are never
committed. `scripts/fetch_vectors.py` downloads them from the bitcoin/bips
commit pinned in `tests/vectors/manifest.json` into `tests/vectors/external/`
and checks each file against its SHA-256. A missing or changed file fails the
test run; no test is skipped for it.

The reference implementation is the oracle for differential tests
(`tests/bip352.py` loads it). It is slow: one vector case takes over a minute,
and that test carries the `slow` marker. `pytest -m "not slow"` leaves it out
while you iterate; the gate runs everything.

## Fuzzing

`fuzz/` holds libFuzzer harnesses for the parsers of the core: address
decoding, key extraction from a transaction input, the scan of a P2PKH
scriptSig, and the witness rules of a taproot input. Two more cover matching
a secret key to the script it signs for, and scanning, with a round trip from
sender to receiver. Each one checks properties of the result, so a wrong
answer stops the run as a crash would.

```bash
CC=clang-21 CXX=clang++-21 scripts/fuzz.sh 60   # seconds per harness
```

The script builds everything, libsecp256k1 included, with AddressSanitizer and
UndefinedBehaviorSanitizer, and keeps each corpus in `build/fuzz/corpus/`. It
needs Clang. A parser you add or change gets a harness, or a new property in
an existing one.

CI runs each harness for a minute on every pull request. Before a release,
run each one for at least 30 minutes:

```bash
CC=clang-21 CXX=clang++-21 scripts/fuzz.sh 1800
```

## Benchmarks

`tools/benchmark.py` times the typed API against the BIP's reference
implementation on cases of the BIP-352 vectors, after checking that both give
the same result, and prints the machine it ran on. Run it on an idle machine:

```bash
python tools/benchmark.py --worst-case
```

[docs/benchmarks.md](docs/benchmarks.md) has the results of one run.

## Releasing

A release is a tag `v<version>` on `main`, where `<version>` is the version
in `pyproject.toml`: `1.0.0` for a final release, `1.0.0rc1` for a release
candidate.

1. On `dev`, set the version in `pyproject.toml` and rename `## Unreleased`
   in `CHANGELOG.md` to `## <version> - <YYYY-MM-DD>`. The text of that
   section becomes the release notes.
2. Run each fuzz harness for 30 minutes (see Fuzzing).
3. Merge `dev` into `main` with a pull request and a merge commit, so that
   the two branches keep one history.
4. Tag the merge commit and push the tag:

   ```bash
   git tag -a v1.0.0rc1 -m "pysilentpayments 1.0.0rc1"
   git push origin v1.0.0rc1
   ```

`.github/workflows/release.yml` checks that the tag is on `main` and matches
the version, builds and tests the sdist and the wheels as CI does
(`scripts/check_dists.py` checks that all 24 wheels are there), attests their
build provenance and makes a GitHub release with the notes, `SHA256SUMS` and
the provenance bundle. Then it uploads a release candidate to TestPyPI and a
final release to PyPI, through Trusted Publishing, which also gives every
file a PEP 740 attestation. The uploads run in the GitHub environments
`testpypi` and `pypi`, which accept only `v*` tags. Each index needs a
Trusted Publisher for project `pysilentpayments`, owner `Zikithezikit`,
repository `pysilentpayments`, workflow `release.yml` and the environment of
the same name.

## Licensing

pysilentpayments is licensed under MIT OR Apache-2.0, at the user's option.
Unless you say otherwise, a contribution you submit is licensed the same way,
without extra terms. Do not paste in code under another license, and do not
copy code from other Silent Payments implementations.

## Reporting security issues

Do not open a public issue for a security problem. Use GitHub's private
vulnerability reporting (Security tab, "Report a vulnerability"); the details
are in [SECURITY.md](SECURITY.md).
