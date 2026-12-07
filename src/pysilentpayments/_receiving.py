"""Finding the outputs of a transaction that belong to a recipient."""

from collections.abc import Sequence

from . import _native
from ._errors import InvalidArgumentError, InvalidTypeError
from ._outpoints import smallest_outpoint
from ._validation import require_bytes, require_bytes_items


def _require_labels(labels: object) -> dict[bytes, bytes]:
    """Return `labels` if it maps 33-byte labels to 32-byte tweaks; `None` is no labels."""
    if labels is None:
        return {}
    if not isinstance(labels, dict):
        raise InvalidTypeError(f"labels must be a dict or None, not {type(labels).__name__}")
    if len(labels) > _native.MAX_LABELS:
        raise InvalidArgumentError(f"labels must have at most {_native.MAX_LABELS} items")
    for label, label_tweak in labels.items():
        require_bytes("a key of labels", label, _native.LABEL_SIZE)
        require_bytes("a value of labels", label_tweak, _native.TWEAK_SIZE)
    return labels


# Six arguments: three describe the transaction and three the recipient.
def scan_outputs(  # noqa: PLR0913
    outpoints: Sequence[bytes],
    input_pubkeys: Sequence[bytes],
    outputs: Sequence[bytes],
    scan_key: bytes,
    spend_pubkey: bytes,
    *,
    labels: dict[bytes, bytes] | None = None,
) -> list[tuple[bytes, bytes, bytes | None]]:
    """Find the outputs of a transaction that pay to a recipient.

    This is "Scanning" of BIP-352, for a recipient that has the whole
    transaction and the outputs it spends.

    `outpoints` has the 36-byte outpoint of every input, as for
    `create_outputs`. `input_pubkeys` has what `extract_input_pubkey` returned
    for the inputs, without the `None`s. `outputs` has the 32-byte key of each
    taproot output of the transaction. A transaction that spends an output
    for which `spends_future_segwit` is true must not be scanned.

    `scan_key` is the secret scan key and `spend_pubkey` the spend public key
    without a label. `labels` maps each label the recipient has handed out,
    and the change label if it uses one, to its tweak: the two values that
    `create_label` returns.

    Returns a `(output, tweak, label)` tuple for each output found. The secret
    key of `output` is the spend key plus `tweak`, modulo the group order;
    `tweak` already includes the tweak of the label. `label` is the label the
    output was found with, or `None`. Treat a tweak like a secret key: with
    the scan key it links the output to the recipient.

    The result is empty if the transaction has no eligible input or if the
    input keys sum to the point at infinity. An entry of `outputs` that is not
    the x coordinate of a point is skipped. No more than `K_MAX` outputs are
    found in one transaction.
    """
    smallest = smallest_outpoint(outpoints)
    pubkeys = require_bytes_items(
        "input_pubkeys", input_pubkeys, _native.PUBLIC_KEY_SIZE, _native.MAX_INPUTS
    )
    if len(pubkeys) > len(outpoints):
        raise InvalidArgumentError("there are more input public keys than outpoints")
    output_keys = require_bytes_items(
        "outputs", outputs, _native.XONLY_PUBKEY_SIZE, _native.MAX_TAPROOT_OUTPUTS
    )
    require_bytes("scan_key", scan_key, _native.SECRET_KEY_SIZE)
    require_bytes("spend_pubkey", spend_pubkey, _native.PUBLIC_KEY_SIZE)
    table = _require_labels(labels)
    # The compiled module looks labels up by binary search.
    sorted_labels = sorted(table)
    return _native.scan_outputs(
        smallest,
        b"".join(pubkeys),
        b"".join(output_keys),
        scan_key,
        spend_pubkey,
        b"".join(sorted_labels),
        tuple(table[label] for label in sorted_labels),
    )
