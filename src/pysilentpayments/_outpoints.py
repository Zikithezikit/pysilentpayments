"""Outpoints, as the functions for sending and receiving take them."""

from . import _native
from ._errors import InvalidArgumentError
from ._validation import require_bytes_items


def smallest_outpoint(outpoints: object) -> bytes:
    """Return the smallest of the outpoints of a transaction, after checking them.

    BIP-352 hashes the outpoint that is smallest in byte order, over every
    input of the transaction, into the shared secret.
    """
    items = require_bytes_items("outpoints", outpoints, _native.OUTPOINT_SIZE, _native.MAX_INPUTS)
    if not items:
        raise InvalidArgumentError("outpoints must not be empty")
    return min(items)
