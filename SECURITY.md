# Security policy

pysilentpayments derives keys that control bitcoin. Please treat a possible
weakness in it accordingly.

## Supported versions

There is no release yet. From 1.0.0 on, the latest release gets security
fixes.

## Reporting a vulnerability

Do not open a public issue for a security problem. Use GitHub's private
vulnerability reporting, which is enabled on this repository:

> <https://github.com/Zikithezikit/pysilentpayments/security/advisories/new>

(reachable from the repository's Security tab, "Report a vulnerability").

A report is easiest to act on when it has:

- a description of the weakness and what you think it allows;
- the affected version or commit, the platform and the Python version;
- a minimal reproduction (a script or a test patch) with freshly generated
  keys. Please do not paste real keys, addresses you own, or wallet data;
- a suggested fix, if you have one.

## Response and disclosure

One person maintains this project, unpaid. Reports are acknowledged as soon as
possible, usually within a few days.

Disclosure is coordinated: you are kept informed, credited in the advisory if
you wish, and the advisory is published when a fix ships.

A weakness in libsecp256k1 itself should go to its maintainers, as described
in <https://github.com/bitcoin-core/secp256k1/blob/master/SECURITY.md>. If it
also affects how this package uses the library, report it here too.

## Scope

In scope: the published `pysilentpayments` package and everything under
`src/`. That covers wrong outputs or missed payments against BIP-352, handling
of secret keys in memory and in error messages, input validation, crashes or
aborts reachable from Python, the randomness source, and the build and release
pipeline.

Out of scope: problems only the party that already holds the keys or controls
the machine can exploit, and bugs in software that merely imports
pysilentpayments.
