# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

Nothing is released yet.

### Added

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
- The exceptions `SilentPaymentsError`, `InvalidTypeError`,
  `InvalidArgumentError`, `InvalidKeyError`, `InvalidLabelError`,
  `InvalidAddressError`, `InvalidInputError` and `InternalError`. Argument
  errors are also `TypeError` or `ValueError`.
