"""Secret and public keys."""

from . import _native
from ._validation import require_bytes


def create_public_key(secret_key: bytes) -> bytes:
    """Return the 33-byte compressed public key of a 32-byte secret key.

    This gives the scan and spend public keys of an address from the scan and
    spend keys. The key is multiplied in constant time. Raises
    `InvalidKeyError` if it is zero or not below the group order.
    """
    require_bytes("secret_key", secret_key, _native.SECRET_KEY_SIZE)
    return _native.create_public_key(secret_key)
