"""Helpers for light clients, which scan with tweak data instead of transactions."""

from collections.abc import Sequence

from . import _native
from ._errors import InvalidArgumentError
from ._outpoints import smallest_outpoint
from ._validation import require_bytes, require_bytes_items, require_uint32


def create_tweak_data(outpoints: Sequence[bytes], input_pubkeys: Sequence[bytes]) -> bytes | None:
    """Return the tweak data of a transaction, for an index server to serve.

    The tweak data is `input_hash * A`, 33 bytes (BIP-352, "Appendix A: Light
    Client Support"). The arguments are those of `scan_outputs`: the outpoint
    of every input, and what `extract_input_pubkey` returned for the inputs,
    without the `None`s.

    Returns `None` for a transaction that has no eligible input or whose input
    keys sum to the point at infinity: it is not a silent payment.
    """
    smallest = smallest_outpoint(outpoints)
    pubkeys = require_bytes_items(
        "input_pubkeys", input_pubkeys, _native.PUBLIC_KEY_SIZE, _native.MAX_INPUTS
    )
    if len(pubkeys) > len(outpoints):
        raise InvalidArgumentError("there are more input public keys than outpoints")
    return _native.create_tweak_data(smallest, b"".join(pubkeys))


def create_candidate_outputs(
    scan_key: bytes, tweak_data: bytes, spend_pubkeys: Sequence[bytes], *, k: int = 0
) -> tuple[bytes, list[bytes]]:
    """Return the output keys that would pay a recipient in a transaction.

    This is "Scanning" of BIP-352 for one `k`, from the tweak data of a
    transaction. `spend_pubkeys` has the spend public key and, for each label
    to look for, the labeled spend public key from
    `create_labeled_spend_pubkey`.

    Returns `(t_k, candidates)`: `candidates` has the 32-byte x-only output key
    `B + t_k * G` for each spend public key `B`, in the same order. A light
    client looks for them, for example in BIP-158 block filters, with `k = 0`
    first and the next `k` after each match. The secret key of an output that
    matches is the spend key plus `t_k`, plus the label tweak for a labeled
    spend public key. Treat `t_k` like a secret key.

    `k` must be below `K_MAX`: a recipient does not look further. The scan key
    is multiplied in constant time.
    """
    require_bytes("scan_key", scan_key, _native.SECRET_KEY_SIZE)
    require_bytes("tweak_data", tweak_data, _native.TWEAK_DATA_SIZE)
    keys = require_bytes_items(
        "spend_pubkeys", spend_pubkeys, _native.PUBLIC_KEY_SIZE, _native.MAX_SPEND_PUBKEYS
    )
    require_uint32("k", k)
    if k >= _native.K_MAX:
        raise InvalidArgumentError(f"k must be below {_native.K_MAX}")
    t_k, candidates = _native.create_candidate_outputs(scan_key, tweak_data, b"".join(keys), k)
    return t_k, [
        candidates[offset : offset + _native.XONLY_PUBKEY_SIZE]
        for offset in range(0, len(candidates), _native.XONLY_PUBKEY_SIZE)
    ]
