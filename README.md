# pysilentpayments

Bitcoin Silent Payments ([BIP-352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki)) for Python, on top of libsecp256k1's `silentpayments` module. A C++20 core wraps the library, and a typed Python API sits on the core. There are no runtime dependencies.

Work in progress. There is no release yet.

The package does the parts of BIP-352 that need the keys:

- silent payment addresses, with labels;
- the outputs of a transaction that pays silent payment addresses;
- scanning a transaction for the outputs that pay a recipient, with the tweak that spends each one;
- tweak data for an index server, and the output keys a light client looks for.

Building, signing and broadcasting transactions, and deriving the scan and spend keys from a seed, are left to your wallet software.

## Installation

```bash
pip install pysilentpayments
```

Python 3.12 or newer. There are wheels for Linux (manylinux and musllinux) on x86_64 and aarch64, macOS on x86_64 and arm64, and Windows on x64 and ARM64: one for CPython 3.12 and newer, and one each for free-threaded CPython 3.14 and 3.15. Anywhere else pip builds from the sdist, which carries the libsecp256k1 sources and needs a C++20 compiler and CMake 3.25 or newer.

## Quickstart

The examples below form one script, [examples/quickstart.py](examples/quickstart.py), which the test suite runs. They make keys from fixed strings so that they run anywhere. Never do that with real keys.

```python
import hashlib

import pysilentpayments as sp


def example_key(name: str) -> sp.Secret:
    # Never derive real keys like this: take them from your wallet.
    return sp.Secret(hashlib.sha256(name.encode()).digest())


scan_key = example_key("scan")
spend_key = example_key("spend")
```

`Secret` holds a secret key. Its repr does not show the bytes, it cannot be pickled, and `bytes(secret)` gives the bytes back when a signer needs them.

### Addresses

A receiver has a scan key and a spend key. Scanning needs the scan key and only the public half of the spend key, so `Receiver` takes the spend public key and the spend key can stay offline.

```python
# Label 1 for a public address, and the change label for your own change.
receiver = sp.Receiver(scan_key, spend_key.public_key(), "sp", labels=(sp.CHANGE_LABEL_M, 1))
print(receiver.address())
print(receiver.address(1))
```

`"sp"` is mainnet and `"tsp"` the test networks. A scan looks for the labels in `labels` only, so `address()` refuses any other label. Do not hand out the address of the change label.

### Sending

For each input of the transaction, the sender gives the outpoint, the scriptPubKey of the output it spends and the secret key that signs for it.

```python
sender_key = example_key("sender")
# A taproot output of the sender, whose output key is that of sender_key.
spent = sp.Outpoint("f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16", 0)
spent_script = b"\x51\x20" + sender_key.public_key()[1:]

recipient = sp.SilentPaymentAddress.decode(str(receiver.address(1)), hrp="sp")
(output_key,) = sp.create_outputs([sp.SenderInput(spent, spent_script, sender_key)], [recipient])
output_script = b"\x51\x20" + output_key
```

`create_outputs` returns one taproot output key per recipient, in the order of the recipients. Every one of them must go into the transaction. It checks that each secret key signs for its scriptPubKey, and refuses a transaction that spends a SegWit output above version 1 or pays addresses of different networks. An input that does not count toward the shared secret, such as a P2WSH input, gets `None` instead of a key.

### Scanning

The receiver scans each transaction with the scriptPubKeys its inputs spend, which a node can give with the block.

```python
# The input and its witness as they appear in the block. The 64 bytes stand
# for the signature, which scanning does not read.
transaction = sp.Transaction(
    inputs=(sp.TxInput(spent, spent_script, witness=(bytes(64),)),),
    outputs=(output_script,),
)
(found,) = receiver.scan(transaction)
assert found.output == output_key
assert found.label == 1
```

The secret key of a found output is the spend key plus `found.tweak`, modulo the order of the group. Scanning does not verify scripts or signatures, so give it transactions from the blockchain.

### Light clients

A light client does not download whole transactions. An index server computes 33 bytes of tweak data for each one:

```python
tweak_data = transaction.tweak_data()
assert tweak_data is not None
```

The client turns the tweak data into the output keys that would pay it, and looks for them, for example in BIP-158 block filters:

```python
t_k, candidates = receiver.candidate_outputs(tweak_data, k=0)
assert candidates[output_key] == 1
```

`candidates` maps each output key to its label, or to `None` for the address without one. After a match, look for the candidates of the next `k`. The secret key of a match is the spend key plus `t_k`, plus the tweak of its label.

## Bytes-level API

`pysilentpayments.raw` has the same operations on `bytes`, in the encodings of BIP-352, for code that keeps its own types. The typed API is built on it.

## Errors

Every exception is a subclass of `SilentPaymentsError`. Those for bad arguments are also `TypeError` or `ValueError`. A message names the argument and the rule it broke, never the value of a key.

## Security

Every operation on a secret key happens in libsecp256k1, and secret keys are multiplied in constant time. The candidate outputs of a light client multiply the generator by `t_k` in variable time, as libsecp256k1's own scanning does with the same value. Python cannot wipe memory, though: a key passed in as `bytes`, and the bytes inside a `Secret`, stay in memory until it is reused. [SECURITY.md](SECURITY.md) has the threat model and says how to report a vulnerability.

## Documentation

- [docs/api.md](docs/api.md) describes every public name.
- [docs/benchmarks.md](docs/benchmarks.md) compares the speed with the BIP's reference implementation.
- [CHANGELOG.md](CHANGELOG.md) lists the changes.
- [CONTRIBUTING.md](CONTRIBUTING.md) explains how to build and test.

## License

MIT OR Apache-2.0, at your option.
