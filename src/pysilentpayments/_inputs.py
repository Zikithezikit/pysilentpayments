"""Transaction inputs (BIP-352, "Inputs For Shared Secret Derivation")."""

from collections.abc import Sequence

from . import _native
from ._validation import require_bytes_at_most, require_bytes_sequence


def extract_input_pubkey(
    script_sig: bytes, witness: Sequence[bytes], script_pubkey: bytes
) -> bytes | None:
    """Return the public key an input adds to the shared secret, or `None`.

    `script_sig` and `witness` are those of the input; `witness` is the list
    of witness stack items, empty for an input without a witness.
    `script_pubkey` is the script of the output the input spends.

    P2TR, P2WPKH, P2SH-P2WPKH and P2PKH inputs have a key. It is returned as
    33 bytes; for P2TR that is the output key with the prefix of an even Y
    coordinate. The result is `None` for every other input, for an
    uncompressed key, and for a P2TR script path spend whose internal key is
    the point H of BIP-341.

    The data must come from a valid transaction: scripts and witness are not
    verified. `None` does not make a transaction ineligible, but see
    `spends_future_segwit`.
    """
    require_bytes_at_most("script_sig", script_sig, _native.MAX_SCRIPT_SIZE)
    require_bytes_at_most("script_pubkey", script_pubkey, _native.MAX_SCRIPT_SIZE)
    items = require_bytes_sequence("witness", witness, _native.MAX_WITNESS_SIZE)
    last = items[-1] if items else b""
    second_last = items[-2] if len(items) > 1 else b""
    return _native.extract_input_pubkey(script_sig, script_pubkey, len(items), last, second_last)


def spends_future_segwit(script_pubkey: bytes) -> bool:
    """Return whether `script_pubkey` is a SegWit output with a version above 1.

    A transaction that spends such an output is not eligible for silent
    payments: a sender must not create outputs for it and a receiver must not
    scan it (BIP-352, "Scanning silent payment eligible transactions").
    """
    require_bytes_at_most("script_pubkey", script_pubkey, _native.MAX_SCRIPT_SIZE)
    return _native.spends_future_segwit(script_pubkey)
