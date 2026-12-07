# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 1.0.0 - 2026-12-07

The first release.

### Added

- A typed API at the top level of the package, built on the bytes-level one.
  Its types are frozen dataclasses that check their fields when they are
  created.
  - `Secret` holds a secret key or a tweak. Its repr hides the bytes, it
    cannot be pickled or copied, and it compares in constant time.
  - `Outpoint`, `TxInput` and `Transaction` describe a transaction.
    `Transaction.tweak_data()` gives what an index server serves for light
    clients.
  - `SilentPaymentAddress` encodes and decodes an address for one network.
  - `create_outputs` takes `SenderInput`s and recipient addresses. It checks
    that each secret key signs for the scriptPubKey its input spends, sorts
    taproot keys from the others itself, and refuses a transaction that spends
    a SegWit version above 1 or pays addresses of different networks.
  - `Receiver` holds a scan key, a spend public key and labels. It gives the
    receiver's addresses, scans a `Transaction` into `FoundOutput`s, and
    computes the candidate outputs of a light client from tweak data. It
    skips a transaction that spends a SegWit version above 1.
- `pysilentpayments.raw`, the bytes-level API, with the functions below. Their
  arguments and results are `bytes` and other built-in types.
- `create_public_key` gives the compressed public key of a secret key, such as
  the scan and spend public keys of an address.
- `encode_address` and `decode_address` for silent payment addresses with the
  `sp` and `tsp` prefixes. Decoding follows the version rules of BIP-352:
  version 0 carries exactly two keys, versions 1 to 30 may carry more data
  after them, version 31 is refused, and an address has at most 1023
  characters.
- `create_label` and `create_labeled_spend_pubkey` for labeled addresses, with
  `CHANGE_LABEL_M` for the change label.
- `extract_input_pubkey` returns the public key that a transaction input adds
  to the shared secret: P2TR (key path and script path, with or without an
  annex, skipped when the internal key is the point H), P2WPKH, P2SH-P2WPKH
  and P2PKH, including a P2PKH scriptSig that does not follow the standard
  form. `spends_future_segwit` tells whether an output has a SegWit version
  above 1, which makes a transaction that spends it ineligible.
- `create_outputs` returns the output keys of a transaction that pays to
  silent payment addresses, one per recipient and in the order given. It takes
  the outpoints of all inputs, the secret keys of the eligible inputs (taproot
  keys apart from the others) and the scan and spend public key of each
  recipient. It raises `NoEligibleInputsError` without a secret key,
  `RecipientLimitError` when more than `K_MAX` (2323) recipients share a scan
  key, and `OutputCreationError` when the secret keys sum to zero.
- `scan_outputs` finds the outputs of a transaction that pay to a recipient,
  from the outpoints, the input public keys, the taproot output keys, the
  scan key, the spend public key and a table of labels. Each output found
  comes with the tweak that spends it and the label it was paid to. A
  transaction without eligible inputs, or whose input keys sum to the point at
  infinity, gives an empty result; output keys that are not points are
  skipped, and the scan stops after `K_MAX` outputs. A label tweak that is
  zero or not below the group order raises `InvalidLabelError`.
- `create_tweak_data` and `create_candidate_outputs` for light clients
  (BIP-352, "Appendix A: Light Client Support"). `create_tweak_data` gives the
  33 bytes `input_hash * A` that an index server serves per transaction, or
  `None` for a transaction that is not a silent payment.
  `create_candidate_outputs` gives `t_k` and, for each spend public key, the
  output key that would pay it at that `k`; the scan key is multiplied in
  constant time.
- The exceptions `SilentPaymentsError`, `InvalidTypeError`,
  `InvalidArgumentError`, `InvalidKeyError`, `InvalidLabelError`,
  `InvalidAddressError`, `InvalidInputError`, `NoEligibleInputsError`,
  `RecipientLimitError`, `OutputCreationError` and `InternalError`. Argument
  errors are also `TypeError` or `ValueError`.
- Every function can be called from many threads at once, also on
  free-threaded Python. The functions that call libsecp256k1 release the GIL
  while it runs.
- A threat model in `SECURITY.md`.
- `docs/benchmarks.md`: timings against the BIP's reference implementation,
  and the scan of a transaction that fills a block.
- Releases are uploaded to PyPI through Trusted Publishing, with a PEP 740
  attestation for every file. The GitHub release has `SHA256SUMS` and a build
  provenance attestation for every file.
