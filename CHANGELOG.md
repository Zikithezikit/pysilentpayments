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
- The exceptions `SilentPaymentsError`, `InvalidTypeError`,
  `InvalidArgumentError`, `InvalidKeyError`, `InvalidLabelError`,
  `InvalidAddressError` and `InternalError`. Argument errors are also
  `TypeError` or `ValueError`.
