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

## Threat model

What pysilentpayments protects, against whom, and what it leaves to the
software that calls it.

### What is at stake

- Secret keys: the scan key, the secret keys of a sender's inputs, and what is
  computed from them, such as their sum, the shared secrets, the output tweaks
  `t_k` and the label tweaks. Scanning needs only the public half of the
  spend key, so `Receiver` takes the spend public key and the spend key can
  stay offline.
- Funds. A wrong output key or a wrong tweak can lose a payment: the
  recipient does not find the output, or cannot spend it.
- Privacy. With the scan key, a tweak or a label tweak, anyone can link
  outputs to an address.

### Data from other people

Addresses, transactions, scriptPubKeys, witnesses and tweak data come from
others: a sender, the blockchain, an index server. Every function checks the
type, length, count and range of each argument before any work with a secret
key, and fails with a typed exception. The limits follow from the weight of a
block; `docs/api.md` lists them. The parsers, key matching and the scan are
fuzzed under AddressSanitizer and UndefinedBehaviorSanitizer, and the Python
test suite runs under both.

The cost of a scan is not bounded so tightly. BIP-352 stops a scan after
K_max (2323) outputs, so scanning a transaction of N outputs takes at most
O(N * K_max) steps, but that is still a lot. A transaction that fills a block
with 23255 taproot outputs, the last 2323 of which pay a receiver with a
label, took 42 seconds to scan on the machine of
[docs/benchmarks.md](docs/benchmarks.md). A transaction that size is far
above the 100 kvB that nodes relay, so it needs a miner's help. Within that
limit a transaction has at most 2323 taproot outputs; the K_max case of the
BIP-352 vectors, with 2324 outputs and a label, took 2.4 seconds. A wallet
that scans blocks should not let one transaction hold up the others.

An index server can withhold tweak data or send wrong tweak data. A light
client then misses payments, but every match is an output it can spend: the
client derives the secret key of a match from the same `t_k`.

### Side channels

libsecp256k1 does the arithmetic on secret keys, in constant time. The C++
code around it does not branch on secret data or use it as an index, and
`Secret` compares with `hmac.compare_digest`. One step is variable time: the
candidate outputs of a light client add `t_k * G` to the spend public key in
variable time, as libsecp256k1's own scan does with the same value. Leaking
`t_k` would link the receiver to the outputs of that one transaction; it gives
away no key.

Python cannot wipe memory. A key passed in as `bytes`, the bytes inside a
`Secret`, and every result stay in memory until the interpreter reuses it, and
can end up in swap or in a core dump. The C++ core keeps secrets in buffers
that it wipes on every path out of a function. Keep secret keys in as few
processes as you can, for as short a time as you can, and turn off core dumps
for processes that hold them.

### Mistakes of the caller

The typed API refuses a secret key that does not sign for the scriptPubKey its
input spends, which also keeps taproot keys apart from the others. It refuses a
transaction that spends a SegWit output above version 1, recipients on
different networks, and an address for a label the receiver does not scan
for. A `Secret` and everything that holds one show no key bytes in their
repr and cannot be pickled.

Some rules it cannot check, so the caller has to keep them:

- `create_outputs` must get every input of the transaction. With one left
  out, the outputs can differ from the ones the recipient looks for.
- Every output key `create_outputs` returns must go into the transaction. A
  recipient looks for the outputs in order, so a gap hides the ones after it.
- A scan must get the scriptPubKeys of the outputs the transaction really
  spends.
- A scan reads no signatures. An output found in a transaction that is
  invalid, or never confirms, is not a payment.

### Threads

The extension keeps one libsecp256k1 context. It is created at import and
randomized with bytes from the operating system; if either step fails, the
import fails. After that the context is only read. Every function that calls
libsecp256k1 releases the GIL while it runs, and every function can be called
from many threads at once, also on free-threaded Python. If libsecp256k1
reported an illegal argument, which would mean that a check of ours is
missing, the call would fail with `InternalError`, and so might a call running
in another thread at that moment.

### What can end the process

Nothing reachable from Python is meant to abort. libsecp256k1's error
callback keeps its default, which aborts, because the library calls it only
on "a hardware failure, miscompilation, memory corruption, serious bug in the
library, or other error that would result in undefined behaviour"
(`include/secp256k1.h`).

### Building

libsecp256k1 is fetched by its commit hash, and the build refuses sources
recorded at another commit. Build and test tools are pinned to exact
versions, GitHub Actions to commit hashes, and the BIP-352 vectors and
reference code to SHA-256 hashes. CI builds the wheels from the sdist. The
package has no runtime dependencies.

A release is built by GitHub Actions from a tag on `main` and uploaded to PyPI
through Trusted Publishing, so no upload token exists, and PyPI shows a PEP
740 attestation for every file. The GitHub release has `SHA256SUMS` and a
build provenance attestation for every file, which
`gh attestation verify <file> --repo Zikithezikit/pysilentpayments` checks.
