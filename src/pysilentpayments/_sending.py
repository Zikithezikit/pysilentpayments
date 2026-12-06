"""Creating the outputs of a transaction that pays silent payment addresses."""

from collections.abc import Sequence

from . import _native
from ._errors import InvalidArgumentError, InvalidTypeError, NoEligibleInputsError
from ._validation import require_bytes_items

# A recipient is a scan public key and a spend public key.
_RECIPIENT_KEYS = 2


def _require_recipients(recipients: object) -> bytes:
    """Return the keys of the recipients, back to back, after checking them."""
    if not isinstance(recipients, (list, tuple)):
        raise InvalidTypeError(
            f"recipients must be a list or tuple, not {type(recipients).__name__}"
        )
    if not recipients:
        raise InvalidArgumentError("recipients must not be empty")
    if len(recipients) > _native.MAX_RECIPIENTS:
        raise InvalidArgumentError(f"recipients must have at most {_native.MAX_RECIPIENTS} items")
    keys: list[bytes] = []
    for index, recipient in enumerate(recipients):
        name = f"recipients[{index}]"
        pair = require_bytes_items(name, recipient, _native.PUBLIC_KEY_SIZE, _RECIPIENT_KEYS)
        if len(pair) != _RECIPIENT_KEYS:
            raise InvalidArgumentError(f"{name} must be a scan and a spend public key")
        keys.extend(pair)
    return b"".join(keys)


def create_outputs(
    outpoints: Sequence[bytes],
    taproot_secret_keys: Sequence[bytes],
    plain_secret_keys: Sequence[bytes],
    recipients: Sequence[tuple[bytes, bytes]],
) -> list[bytes]:
    """Return the output key for each recipient, in the order of `recipients`.

    This is "Creating outputs" of BIP-352. Each result is the 32-byte x-only
    key of a taproot output. Every output must go into the transaction: if
    one of several outputs for the same scan key is left out, the recipient
    may not find the others.

    `outpoints` has the outpoint of every input of the transaction, also of
    the inputs that are not eligible. An outpoint is 36 bytes: the txid in
    the byte order of the transaction, which is the reverse of how a txid is
    displayed, then the output index as four little-endian bytes.

    `taproot_secret_keys` has the secret key of each eligible P2TR input: the
    key that signs for the output key, with the taproot tweak applied.
    `plain_secret_keys` has the secret key of each eligible P2WPKH,
    P2SH-P2WPKH and P2PKH input. An input is eligible if
    `extract_input_pubkey` returns a key for it. A transaction that spends an
    output for which `spends_future_segwit` is true must not pay to a silent
    payment address at all.

    `recipients` has a `(scan_pubkey, spend_pubkey)` pair for each output, as
    `decode_address` returns them. The same pair may occur more than once.

    Raises `NoEligibleInputsError` if both lists of secret keys are empty,
    `RecipientLimitError` if more than `K_MAX` recipients have the same scan
    public key, and `OutputCreationError` if the secret keys sum to zero.
    """
    all_outpoints = require_bytes_items(
        "outpoints", outpoints, _native.OUTPOINT_SIZE, _native.MAX_INPUTS
    )
    if not all_outpoints:
        raise InvalidArgumentError("outpoints must not be empty")
    taproot_keys = require_bytes_items(
        "taproot_secret_keys", taproot_secret_keys, _native.SECRET_KEY_SIZE, _native.MAX_INPUTS
    )
    plain_keys = require_bytes_items(
        "plain_secret_keys", plain_secret_keys, _native.SECRET_KEY_SIZE, _native.MAX_INPUTS
    )
    recipient_keys = _require_recipients(recipients)
    if not taproot_keys and not plain_keys:
        raise NoEligibleInputsError("no secret key of an eligible input was given")
    if len(taproot_keys) + len(plain_keys) > len(all_outpoints):
        raise InvalidArgumentError("there are more secret keys than outpoints")
    # BIP-352, "Creating outputs": the smallest outpoint in byte order.
    outputs = _native.create_outputs(
        min(all_outpoints), tuple(taproot_keys), tuple(plain_keys), recipient_keys
    )
    return [
        outputs[offset : offset + _native.XONLY_PUBKEY_SIZE]
        for offset in range(0, len(outputs), _native.XONLY_PUBKEY_SIZE)
    ]
