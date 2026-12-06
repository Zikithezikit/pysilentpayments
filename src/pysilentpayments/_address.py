"""Silent payment addresses (BIP-352, "Address encoding" and "Versions")."""

from . import _native
from ._errors import InvalidAddressError
from ._validation import require_bytes, require_str

HRP_MAINNET = "sp"
HRP_TESTNET = "tsp"


def encode_address(scan_pubkey: bytes, spend_pubkey: bytes, hrp: str) -> str:
    """Encode a version 0 silent payment address.

    `scan_pubkey` and `spend_pubkey` are 33-byte compressed public keys. For a
    labeled address pass the labeled spend key from
    `create_labeled_spend_pubkey`. `hrp` is `"sp"` for mainnet and `"tsp"` for
    the test networks; there is no default, so that the network is always a
    choice.
    """
    require_bytes("scan_pubkey", scan_pubkey, _native.PUBLIC_KEY_SIZE)
    require_bytes("spend_pubkey", spend_pubkey, _native.PUBLIC_KEY_SIZE)
    if require_str("hrp", hrp) not in (HRP_MAINNET, HRP_TESTNET):
        raise InvalidAddressError("hrp must be 'sp' or 'tsp'")
    return _native.encode_address(scan_pubkey, spend_pubkey, hrp)


def decode_address(address: str) -> tuple[str, int, bytes, bytes]:
    """Decode a silent payment address.

    Returns `(hrp, version, scan_pubkey, spend_pubkey)`. Check `hrp` against
    the network you are on. A version 0 address must carry exactly the two
    keys. For versions 1 to 30 the first two keys are returned and anything
    after them is ignored, as the BIP asks of a version 0 sender. Version 31
    is refused.
    """
    if len(require_str("address", address)) > _native.MAX_ADDRESS_LENGTH:
        raise InvalidAddressError("address is longer than 1023 characters")
    if not address.isascii():
        raise InvalidAddressError("address is not a Bech32m string")
    return _native.decode_address(address.encode("ascii"))
