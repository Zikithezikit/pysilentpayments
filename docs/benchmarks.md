# Benchmarks

The results of one run of `python tools/benchmark.py --worst-case`, on
7 December 2026, with nothing else busy on the machine:

- CPU: Intel Core i7-7700 at 3.60 GHz, 4 cores and 8 threads
- OS: Ubuntu 26.04.1, Linux 7.0
- Python: CPython 3.12.14
- pysilentpayments 0.1.0.dev0 at the commit that added this file, built from
  source with GCC 15.2 against libsecp256k1 v0.8.0

## Against the reference implementation

Each row runs one case of the BIP-352 vectors through the typed API and
through `reference.py`, the BIP's reference implementation in pure Python,
with the same data. The script first checks that the two give the same
result. A time is the median of as many calls as fit in two seconds, or of
one call when that takes longer. The reference gets its labels computed
beforehand, as `Receiver` does when it is created.

| Operation | pysilentpayments | reference.py | Ratio |
| --- | ---: | ---: | ---: |
| `create_outputs`, "Simple send: two inputs" | 118 us | 14.14 ms | 120 |
| `Receiver.scan`, "Simple send: two inputs" | 89 us | 21.44 ms | 240 |
| `Receiver.scan`, three outputs and a label | 182 us | 31.41 ms | 173 |
| `Receiver.scan`, the K_max case (2324 outputs) | 2.36 s | 6.98 s | 3 |

The K_max case pays 2323 outputs to a receiver that scans for the change
label. libsecp256k1 v0.8.0 looks for each `k` from the first output again,
outputs it has already found included, and with labels it computes two label
candidates for every output it passes. The reference drops an output from
the list once it is found, which is why the gap is small on this case.

## A transaction that fills a block

A block holds at most 23255 taproot outputs. In a transaction with that
many, a single taproot input pays the last 2323 outputs to the receiver, the
most a scan finds, and the other outputs pay keys that are not the
receiver's. So each `k` passes every output before its own. The reference is
not run on it: it would take hours.

| Receiver | Time to scan |
| --- | ---: |
| without labels | 1.12 s |
| with the change label | 42.47 s |

Nodes do not relay a transaction of more than 100 kvB, so one this size needs
a miner to put it in a block. A transaction within that limit has at most
2323 taproot outputs, like the K_max case above. `SECURITY.md` says what this
means for a wallet that scans blocks.
