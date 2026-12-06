# AGENTS.md: instructions for AI coding agents

You are working on **pysilentpayments**, a Python package for Bitcoin Silent Payments (BIP-352). The cryptography is libsecp256k1's `silentpayments` module. This repository adds a C++20 core around it, a nanobind binding and a typed Python API, released under MIT OR Apache-2.0. People will use it to derive keys that hold money: a wrong output key loses funds, and a leaked scan or spend key costs privacy or funds. A test that passes is necessary but not sufficient.

Work comes from GitHub issues. Read the issue you are assigned before you start. The 1.0.0 release is tracked in issue #1.

## Non-negotiables

1. **Follow the sources, not memory.** BIP-352 and the libsecp256k1 headers are the specification. Before you write or review code for a step of the BIP, read that step and name it in a comment (`// BIP-352, "Creating outputs", step 3`). When the brief, an issue or your memory disagrees with the source, the source wins; say so in the PR.
2. **Never weaken a check to make it pass.** No loosened assertion, skipped vector, `xfail`, lowered coverage threshold or disabled lint. If a vector fails, find out why. If you think a check is wrong, show evidence from a primary source and say so.
3. **Never invent test vectors or benchmark numbers.** Expected values come from the official BIP-352 vectors or from the BIP's reference implementation run as an oracle, never from the code under test. A number in the docs comes from a run you can name.
4. **No runtime dependencies.** The package has none. Build and test tools are pinned exactly in `pyproject.toml` and `requirements-*.txt`. Moving the libsecp256k1 pin (`extern/secp256k1.json`) is a reviewed change of its own: read the upstream changelog and the diff of the `silentpayments` module first.
5. **No cryptography of our own where libsecp256k1 has it.** Scalar and point arithmetic, tagged hashes and key validation go through the library. Do not write field or group arithmetic.
6. **Don't touch the public API** beyond what the issue asks. No renames, no removals, no behavior changes on the side.
7. **Don't claim what you didn't verify.** In PR descriptions and reports, separate "verified (how)" from "believed". If you couldn't run something, say so.

## Coding standard

`CODING_STANDARD.md` is binding: the ten rules, how each applies to the core, the binding and the Python package, and the register of deviations. A new deviation needs a row in that register in the same PR. `tools/check_power_of_ten.py` checks what compilers and linters do not.

## Secret handling

These apply to secret keys (input keys, the scan key, the spend key), sums and negations of them, ECDH shared secrets, output tweaks and random seeds.

- Hold secret bytes in `sp::SecretBytes`, which cannot be copied and wipes itself on destruction and on move. Wipe any other temporary with `sp::secure_wipe` on every path out of the function.
- No branch, array index or loop bound in our code depends on secret data. Arithmetic on secrets happens inside libsecp256k1. No `==` or `memcmp` on secret bytes.
- **Never put secret material in an exception, a log line or a `repr`.** An error names the argument and the rule it broke, never the value.
- Validate inputs (types, exact lengths, ranges, counts) before any work that depends on a secret, and fail with a typed error.
- Randomness comes from the operating system through `sp::os_random`. A failure is an error; there is no fallback.
- libsecp256k1 is called only from `src/core/secp.cpp`. An illegal-argument callback from the library means a check of ours is missing: the call fails as an internal error. The library's error callback keeps its default, which aborts, because it fires only when the library's own state is corrupt.

## Python rules

- Every public function validates its arguments before it calls the binding and raises one of the package's typed exceptions, never a bare `Exception`. The exceptions live in `_errors.py` under `SilentPaymentsError`; the checks are the `require_*` functions of `_validation.py`.
- Keep `__all__` and `src/pysilentpayments/_native.pyi` in sync with the code. The stub is generated: `python -m nanobind.stubgen -q -m pysilentpayments._native -o src/pysilentpayments/_native.pyi`. `tests/test_stub.py` fails when it is stale.
- Use the BIP's terms for names (scan key, spend key, label, tweak, outpoint).

## Constants, not magic numbers

Applies to all new code, C++ and Python, tests included.

- Give every number a name unless its meaning is obvious on the line. `0`, `1` and a loop over the 8 bits of a byte are fine. A size, a limit, an offset, a version or a count is not: it gets a `constexpr` or a module constant, with a comment that says where it comes from (a BIP section, a consensus rule, a libsecp256k1 header).
- Derive instead of retyping. Build sizes from the constants in `src/core/limits.hpp`. If the same literal appears twice, it needs a name.
- Expected values in test vectors are data, not magic numbers.

## Workflow

- Branch from `dev` as `<type>/<issue>-<short-name>` (e.g. `fix/49-label-range`), and open every PR against `dev`. Never target `main`; it moves only when `dev` is merged for a release.
- One issue (or less) per PR. Conventional Commit messages (`feat:`, `fix:`, `security:`, `test:`, `docs:`, `ci:`, `build:`). Never push directly to `main` or `dev`, and never force-push them.
- **Every commit must pass on its own.** PRs are rebase-merged, so each commit lands on `dev` as it is. Each one must pass `scripts/check.sh`, not just the last.
- **Fix code in the commit that introduced it.** When review or CI finds a problem, don't add a "fix review comments" commit. Make a fixup commit and fold it in:
  ```bash
  git commit --fixup=<sha-of-commit-being-fixed>
  GIT_SEQUENCE_EDITOR=: git rebase -i --autosquash dev
  git push --force-with-lease          # only ever on your own topic branch
  ```
  Rebase onto the latest `dev` the same way instead of merging `dev` into your branch.
- Keep refactors separate from behavior changes.
- Merge only when CI is green.
- Add a line under `## Unreleased` in `CHANGELOG.md` for user-visible changes. The version lives in `pyproject.toml` only; the extension reads it at build time.
- Planning notes, decision logs and analysis stay out of the repository. They belong in the issue or the PR.

### PR descriptions written by agents

- The description goes to the maintainer and reviewers as prose, not as a template shape. Keep the facts (commit list, verification commands and outcomes, sources checked) and state them plainly. Read the draft once as a reviewer would and rewrite anything that reads like generated text: bold decoration on every item, dashes chaining every clause, staged close-outs, emphasis without a fact.
- Post only character-safe text. Write the body or comment to a file first and check that it is 7-bit ASCII (`grep -nP '[^\x00-\x7F]' <file>` must report no matches) before creating or editing it. Use ASCII hyphens and straight quotes.
- Create and update PR and issue text through the REST API from that file, for example `gh api -X PATCH repos/Zikithezikit/pysilentpayments/pulls/<number> -F body=@<file>`, then read the body back with `gh api ... --jq .body` and run the ASCII check again. What GitHub stores is what reviewers see.

### Before saying you're done

Run the gate in the project's `.venv` and report the result:

```bash
scripts/check.sh
```

Then prove every commit in the branch passes, not only the tip:

```bash
git rebase --exec scripts/check.sh dev
```

If you touched secret-handling code, also complete the PR checklist below.

## Online sources

Specifications and advisories change. At the start of each issue, and whenever you rely on a detail of the BIP or of the library:

1. Check the primary sources:
   - BIP-352: <https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki>, and its test vectors and reference code in <https://github.com/bitcoin/bips/tree/master/bip-0352>
   - libsecp256k1: <https://github.com/bitcoin-core/secp256k1>, above all `include/secp256k1_silentpayments.h` and `CHANGELOG.md`
   - BIP-341 (Taproot) and BIP-350 (Bech32m) for input and address rules
   - nanobind: <https://nanobind.readthedocs.io>
   - Advisories: GitHub Advisory DB <https://github.com/advisories>, NVD <https://nvd.nist.gov/vuln/search>
2. Record in the PR: source URL, date checked, and what you found (including "no change").
3. Treat blogs, news and search-engine summaries as leads. Confirm on the primary source before acting on them.
4. External test vectors and the BIP's reference code are never committed. They are downloaded from a pinned commit and checked against SHA-256 hashes. Don't silently change a pin or a hash.
5. Other implementations (Bitcoin Core, the Rust `silentpayments` crate) are for reading and for comparing outputs. Never copy their code into this repository.

## Security-review agents

When asked to audit code, you are a reviewer, not an implementer: don't change code in the same task unless told to. For each issue, report:

```
ID: SEC-<NNN>
Title:
Severity: Critical / High / Medium / Low / Info (with one-line rationale)
Location: path:line (function)
Class: secret-handling | memory-safety | input-validation | rng | abort/DoS | api-misuse | spec-deviation | supply-chain
Evidence: what you observed (code, test output, sanitizer report). Mark it "hypothesis" if not demonstrated.
Related: CVE / advisory / BIP section, with link
Suggested fix + test that would catch a regression
```

Check at least: everything in the secret-handling rules above; every path from Python input to a libsecp256k1 call (can it reach an `ARG_CHECK`?); bounds on counts and lengths; wiping on every exit path including errors; the randomness source and its error handling; whether anything reachable from Python can abort the process; and misuse the typed API should prevent (keys of the wrong kind, networks mixed up). Report "no findings" per area explicitly instead of omitting it.

## PR checklist (copy into the PR description)

```
- [ ] BIP-352 steps named in code for new protocol logic
- [ ] Official vectors pass; none skipped or edited
- [ ] No secret-dependent branches or indexing in our code; no secrets in errors, logs or reprs
- [ ] Secret intermediates wiped on all paths
- [ ] Inputs validated before secret-dependent work; a negative test per validation branch
- [ ] No new runtime deps; no new deviation from CODING_STANDARD.md (or it is in the register)
- [ ] No magic numbers: sizes, limits and counts are named, documented constants
- [ ] scripts/check.sh green on every commit (`git rebase --exec`)
- [ ] Review fixes folded into the commits they fix; rebased on current `dev`
- [ ] CHANGELOG updated (if user-visible)
- [ ] Sources checked: <url>, <date>, <result>
```
