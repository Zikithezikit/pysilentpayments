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
- `create_outputs` returns the output keys of a transaction that pays to
  silent payment addresses, one per recipient and in the order given. It takes
  the outpoints of all inputs, the secret keys of the eligible inputs (taproot
  keys apart from the others) and the scan and spend public key of each
  recipient. It raises `NoEligibleInputsError` without a secret key,
  `RecipientLimitError` when more than `K_MAX` (2323) recipients share a scan
  key, and `OutputCreationError` when the secret keys sum to zero.
- The exceptions `SilentPaymentsError`, `InvalidTypeError`,
  `InvalidArgumentError`, `InvalidKeyError`, `InvalidLabelError`,
  `InvalidAddressError`, `InvalidInputError`, `NoEligibleInputsError`,
  `RecipientLimitError`, `OutputCreationError` and `InternalError`. Argument
  errors are also `TypeError` or `ValueError`.
