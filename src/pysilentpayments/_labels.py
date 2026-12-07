"""Labels (BIP-352, "Address encoding" and "Scanning")."""

from . import _native
from ._validation import require_bytes, require_uint32

CHANGE_LABEL_M = 0
"""The label number BIP-352 reserves for change outputs."""


def create_label(scan_key: bytes, m: int) -> tuple[bytes, bytes]:
    """Create the label number `m` for a scan key.

    Returns `(label, label_tweak)`. `label` is the 33-byte point to add to the
    spend public key and to look for when scanning. `label_tweak` is the
    32-byte scalar to add to the spend key when spending an output found with
    this label; keep it as private as the scan key. `m = 0` is the change
    label and must not be handed out.
    """
    require_bytes("scan_key", scan_key, _native.SECRET_KEY_SIZE)
    require_uint32("m", m)
    return _native.create_label(scan_key, m)


def create_labeled_spend_pubkey(spend_pubkey: bytes, label: bytes) -> bytes:
    """Return the spend public key with a label added: B_m = B_spend + label."""
    require_bytes("spend_pubkey", spend_pubkey, _native.PUBLIC_KEY_SIZE)
    require_bytes("label", label, _native.LABEL_SIZE)
    return _native.create_labeled_spend_pubkey(spend_pubkey, label)
