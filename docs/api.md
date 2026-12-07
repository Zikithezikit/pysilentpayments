# API reference

The names at the top level of `pysilentpayments` form the typed API. The module `pysilentpayments.raw` has the same operations on `bytes`. Section names in quotes refer to [BIP-352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki).

Every function checks its arguments before it does any work and raises one of the exceptions listed at the end. The types are frozen dataclasses with `__slots__`, and they check their fields when they are created.

Every function can be called from many threads at once, on free-threaded Python too. The functions that call libsecp256k1 release the GIL while it runs.

## Constants

| Name | Value | Meaning |
| --- | --- | --- |
| `HRP_MAINNET` | `"sp"` | Prefix of mainnet addresses. |
| `HRP_TESTNET` | `"tsp"` | Prefix of addresses for the test networks. |
| `CHANGE_LABEL_M` | `0` | Number of the change label ("Labels for change"). |
| `K_MAX` | `2323` | The most outputs a transaction can pay to one scan key ("Creating outputs"). |
| `MAX_ADDRESS_LENGTH` | `1023` | The longest address that decodes ("Address encoding"). |
| `__version__` | | Version of the package, as a string. |

## Limits

A transaction that fits in a block has at most 24390 inputs, 23255 taproot outputs and 111111 outputs. The functions refuse more than that, and refuse scripts over 10000 bytes and witness items over 4000000 bytes. A receiver has at most 1000000 labels.

## Keys and secrets

### `Secret`

```python
Secret(value: bytes)
```

Thirty-two secret bytes: a secret key, such as the scan key or the spend key, or a tweak. `value` must be 32 bytes.

- `bytes(secret)` returns the bytes.
- `repr(secret)` and `str(secret)` return `Secret(<redacted>)`, also inside the repr of a type that holds one.
- Two secrets are equal if their bytes are, and the comparison takes the same time either way. A `Secret` is never equal to `bytes`.
- A `Secret` is not hashable. Pickling or copying it raises `InvalidTypeError`, and so does pickling anything that holds one.
- `secret.public_key()` returns the 33-byte compressed public key of the secret key. It raises `InvalidKeyError` if the bytes are zero or not below the order of the group.

Python cannot wipe memory, so the bytes may stay in memory after use. A `Secret` keeps them out of logs, tracebacks and pickles.

## Addresses

### `SilentPaymentAddress`

```python
SilentPaymentAddress(scan_pubkey: bytes, spend_pubkey: bytes, hrp: str)
```

A silent payment address. Both keys are 33-byte compressed points; for a labeled address `spend_pubkey` is the labeled spend public key. `hrp` is `"sp"` or `"tsp"`. Raises `InvalidKeyError` for a key that is not a point and `InvalidAddressError` for another `hrp`.

- `str(address)` is the version 0 encoding.
- `SilentPaymentAddress.decode(address: str, *, hrp: str)` decodes an address of the network `hrp`. It raises `InvalidAddressError` for an address of another network, and for every error `raw.decode_address` raises. An address of version 1 to 30 decodes to its first two keys ("Versions"), and `str()` of the result is then the version 0 address of those keys.

## Transactions

### `Outpoint`

```python
Outpoint(txid: str, vout: int)
```

The output an input spends. `txid` is 64 hexadecimal digits, as RPCs and block explorers show it, and is kept in lower case. `vout` is the index of the output, from 0 to 2**32 - 1.

- `outpoint.serialize()` returns the 36 bytes a transaction holds: the txid in reverse byte order, then `vout` as four little-endian bytes.

### `TxInput`

```python
TxInput(outpoint: Outpoint, script_pubkey: bytes, script_sig: bytes = b"", witness: tuple[bytes, ...] = ())
```

An input of a transaction. `script_pubkey` is the script of the output the input spends, which a transaction does not contain: get it from the previous transaction or from your node. `witness` has the items of the witness stack.

### `Transaction`

```python
Transaction(inputs: tuple[TxInput, ...], outputs: tuple[bytes, ...])
```

A transaction, as a receiver scans it. `inputs` has every input and must not be empty; `outputs` has the scriptPubKey of every output. Taproot outputs, `OP_1` and a push of 32 bytes, are the ones a scan checks.

- `transaction.tweak_data()` returns the 33 bytes `input_hash * A` that an index server serves to light clients ("Appendix A: Light Client Support", "Tweak Data"). It returns `None` for a transaction that is not a silent payment: one that spends a SegWit output above version 1, has no input that counts, or whose input keys sum to the point at infinity.

## Sending

### `SenderInput`

```python
SenderInput(outpoint: Outpoint, script_pubkey: bytes, secret_key: Secret | None)
```

An input of a transaction the sender builds. `script_pubkey` is the script of the output it spends. `secret_key` is the key that signs for it; for P2TR it is the key with the taproot tweak applied. Use `None` for an input that does not count toward the shared secret ("Inputs For Shared Secret Derivation"): every input that is not P2TR, P2WPKH, P2SH-P2WPKH or P2PKH, an input with an uncompressed key, and a P2TR script path spend whose internal key is the point H of BIP-341.

### `create_outputs`

```python
create_outputs(inputs: Sequence[SenderInput], recipients: Sequence[SilentPaymentAddress]) -> list[bytes]
```

"Creating outputs". Returns the 32-byte x-only output key for each recipient, in the order of `recipients`. The scriptPubKey of an output is `OP_1` and a push of the key. Put every output into the transaction: if one of several outputs to the same scan key is missing, the recipient may not find the others.

`inputs` has every input of the transaction. The same address may appear more than once in `recipients` and gets an output each time.

Raises:

- `InvalidKeyError` if a secret key does not sign for the scriptPubKey of its input: a P2TR output key must be its x-only public key, P2PKH and P2WPKH must hold the HASH160 of its compressed public key, P2SH the HASH160 of the P2WPKH script of that hash. A key for any other kind of script is refused too.
- `InvalidInputError` if an input spends a SegWit output above version 1, which makes the transaction ineligible ("Scanning silent payment eligible transactions").
- `InvalidAddressError` if the recipients are not all on the same network.
- `NoEligibleInputsError` if no input has a secret key.
- `RecipientLimitError` if more than `K_MAX` recipients share a scan public key.
- `OutputCreationError` if the secret keys sum to zero.

## Receiving

### `Receiver`

```python
Receiver(scan_key: Secret, spend_pubkey: bytes, hrp: str, labels: tuple[int, ...] = ())
```

A recipient of silent payments. `spend_pubkey` is the spend public key: the spend key itself is not needed. `hrp` is `"sp"` or `"tsp"`. `labels` has the numbers of the labels to scan for, each from 0 to 2**32 - 1; the receiver keeps them sorted and without repetition. Creating a receiver computes every label, so it takes time in proportion to the number of labels.

- `receiver.scan_pubkey` is the scan public key.
- `receiver.address(label: int | None = None)` returns the address without a label, or the address with the label `label`, which must be one of `labels` (`InvalidLabelError` otherwise). Do not hand out the address of the change label.
- `receiver.scan(transaction: Transaction)` returns a `FoundOutput` for each output of the transaction that pays this receiver ("Scanning"). The result is empty for a transaction that is not a silent payment, including one that spends a SegWit output above version 1. It finds at most `K_MAX` outputs in one transaction. Scanning does not verify scripts or signatures: give it transactions from the blockchain.
- `receiver.candidate_outputs(tweak_data: bytes, *, k: int = 0)` returns `(t_k, candidates)` for a light client: `t_k` is a `Secret`, and `candidates` maps the 32-byte x-only key of each output that would pay this receiver at `k` to the number of its label, or to `None` for the address without a label. Look for the candidates of `k = 0` first, and for those of the next `k` after each match. The secret key of a matching output is the spend key plus `t_k`, plus the label tweak from `raw.create_label` for a label. `k` must be below `K_MAX`. The scan key is multiplied in constant time; the generator is multiplied by `t_k` in variable time, as in libsecp256k1's own scanning.

### `FoundOutput`

```python
FoundOutput(output: bytes, tweak: Secret, label: int | None)
```

An output that pays a receiver. `output` is its 32-byte x-only key. The secret key that spends it is the spend key plus `tweak`, modulo the order of the group; for a labeled output `tweak` includes the tweak of the label. `label` is the number of the label the output was paid to, or `None`.

## `pysilentpayments.raw`

The bytes-level functions. Keys are `bytes`: 32 for a secret key or a tweak, 33 for a compressed public key or a label, 32 for an x-only output key. An outpoint is its 36 serialized bytes.

### `create_public_key`

```python
create_public_key(secret_key: bytes) -> bytes
```

The compressed public key of a secret key. Raises `InvalidKeyError` if the key is zero or not below the order of the group.

### `encode_address`

```python
encode_address(scan_pubkey: bytes, spend_pubkey: bytes, hrp: str) -> str
```

A version 0 address ("Address encoding"). `hrp` is `"sp"` or `"tsp"`, with no default.

### `decode_address`

```python
decode_address(address: str) -> tuple[str, int, bytes, bytes]
```

Returns `(hrp, version, scan_pubkey, spend_pubkey)`. A version 0 address must carry exactly the two keys; for versions 1 to 30 the first two keys are returned and the rest is ignored. Version 31 is refused, as are addresses longer than 1023 characters and keys that are not points.

### `create_label`

```python
create_label(scan_key: bytes, m: int) -> tuple[bytes, bytes]
```

"Labels". Returns `(label, label_tweak)`: the 33-byte point to add to the spend public key, and the 32-byte tweak to add to the spend key when spending. Keep the tweak as private as the scan key.

### `create_labeled_spend_pubkey`

```python
create_labeled_spend_pubkey(spend_pubkey: bytes, label: bytes) -> bytes
```

The spend public key with a label added: `B_m = B_spend + label`.

### `extract_input_pubkey`

```python
extract_input_pubkey(script_sig: bytes, witness: Sequence[bytes], script_pubkey: bytes) -> bytes | None
```

"Inputs For Shared Secret Derivation". The public key an input adds to the shared secret, or `None` for an input that does not count. For P2TR it is the output key with the prefix of an even Y coordinate. The data must come from a valid transaction.

### `spends_future_segwit`

```python
spends_future_segwit(script_pubkey: bytes) -> bool
```

Whether a scriptPubKey is a SegWit output above version 1. A transaction that spends one is not eligible.

### `create_outputs` (bytes-level)

```python
create_outputs(outpoints: Sequence[bytes], taproot_secret_keys: Sequence[bytes], plain_secret_keys: Sequence[bytes], recipients: Sequence[tuple[bytes, bytes]]) -> list[bytes]
```

"Creating outputs" without scripts: the caller sorts the secret keys of the inputs that count into those of P2TR inputs and the others, and must not call it for a transaction that spends a SegWit output above version 1. `recipients` has a `(scan_pubkey, spend_pubkey)` pair per output. Raises like the typed `create_outputs`, except for the checks that need scripts.

### `scan_outputs`

```python
scan_outputs(outpoints: Sequence[bytes], input_pubkeys: Sequence[bytes], outputs: Sequence[bytes], scan_key: bytes, spend_pubkey: bytes, *, labels: dict[bytes, bytes] | None = None) -> list[tuple[bytes, bytes, bytes | None]]
```

"Scanning". `input_pubkeys` has what `extract_input_pubkey` returned, without the `None`s; `outputs` has the x-only key of each taproot output; `labels` maps each label to its tweak, as `create_label` returns them. Returns `(output, tweak, label)` for each output found, where `label` is the 33-byte label or `None`. A label tweak that is zero or not below the order of the group raises `InvalidLabelError`.

### `create_tweak_data`

```python
create_tweak_data(outpoints: Sequence[bytes], input_pubkeys: Sequence[bytes]) -> bytes | None
```

"Tweak Data": `input_hash * A`, or `None` for a transaction without input keys or whose input keys sum to the point at infinity.

### `create_candidate_outputs`

```python
create_candidate_outputs(scan_key: bytes, tweak_data: bytes, spend_pubkeys: Sequence[bytes], *, k: int = 0) -> tuple[bytes, list[bytes]]
```

Returns `(t_k, candidates)`, with the x-only key `B + t_k * G` for each spend public key `B`, in order. Pass the spend public key and the labeled spend public key of each label. Treat `t_k` like a secret key.

## Exceptions

```text
SilentPaymentsError
    InvalidTypeError          also a TypeError
    InvalidArgumentError      also a ValueError
        InvalidKeyError
        InvalidLabelError
        InvalidAddressError
        InvalidInputError
        NoEligibleInputsError
        RecipientLimitError
    OutputCreationError
    InternalError
```

- `SilentPaymentsError`: the base class of every exception the package raises.
- `InvalidTypeError`: an argument has the wrong type.
- `InvalidArgumentError`: an argument has the wrong length, is out of range, or there are too many items.
- `InvalidKeyError`: a secret key is zero or not below the order of the group, a public key is not a point on the curve, or a secret key does not sign for its input.
- `InvalidLabelError`: a label is not a point, cancels the spend public key, is not one of a receiver's labels, or has a tweak out of range.
- `InvalidAddressError`: a string is not an address this version can use, or is for another network.
- `InvalidInputError`: the data of an input cannot belong to a valid transaction, or a transaction spends a SegWit output above version 1.
- `NoEligibleInputsError`: no input of a transaction counts toward the shared secret.
- `RecipientLimitError`: more than `K_MAX` recipients share a scan public key.
- `OutputCreationError`: the secret keys of the inputs sum to zero.
- `InternalError`: a check that should never fail did. Please report it.

A message names the argument and the rule it broke. It never contains the value of a key or a tweak.
