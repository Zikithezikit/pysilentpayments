"""Silent payment addresses (BIP-352, "Address encoding" and "Versions")."""

from dataclasses import dataclass
from typing import Self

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


@dataclass(frozen=True, slots=True)
class SilentPaymentAddress:
    """A silent payment address: a scan public key, a spend public key and a network.

    The keys are 33-byte compressed points; for a labeled address the spend
    public key is the labeled one. `hrp` is `"sp"` for mainnet and `"tsp"` for
    the test networks. `str(address)` is the version 0 encoding.
    """

    scan_pubkey: bytes
    spend_pubkey: bytes
    hrp: str

    def __post_init__(self) -> None:
        # Encoding checks the types, the lengths, the network and both points.
        encode_address(self.scan_pubkey, self.spend_pubkey, self.hrp)

    def __str__(self) -> str:
        return encode_address(self.scan_pubkey, self.spend_pubkey, self.hrp)

    @classmethod
    def decode(cls, address: str, *, hrp: str) -> Self:
        """Decode an address, which must be for the network `hrp`.

        Versions 1 to 30 decode to their first two keys, as `decode_address`
        explains; `str()` of the result is then the version 0 encoding.
        """
        if require_str("hrp", hrp) not in (HRP_MAINNET, HRP_TESTNET):
            raise InvalidAddressError("hrp must be 'sp' or 'tsp'")
        address_hrp, _, scan_pubkey, spend_pubkey = decode_address(address)
        if address_hrp != hrp:
            raise InvalidAddressError(f"address is not for the network {hrp!r}")
        return cls(scan_pubkey, spend_pubkey, hrp)
