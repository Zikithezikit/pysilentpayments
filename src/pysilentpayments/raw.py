"""The bytes-level API of pysilentpayments.

Every argument and result here is `bytes`, `str`, `int`, or a list, tuple or
dict of them, in the encodings BIP-352 uses. The functions validate their
arguments like the rest of the package and raise its typed exceptions. The
typed API at the top level of the package is built on them.
"""

from ._address import decode_address, encode_address
from ._inputs import extract_input_pubkey, spends_future_segwit
from ._keys import create_public_key
from ._labels import create_label, create_labeled_spend_pubkey
from ._light_client import create_candidate_outputs, create_tweak_data
from ._receiving import scan_outputs
from ._sending import create_outputs

__all__ = [
    "create_candidate_outputs",
    "create_label",
    "create_labeled_spend_pubkey",
    "create_outputs",
    "create_public_key",
    "create_tweak_data",
    "decode_address",
    "encode_address",
    "extract_input_pubkey",
    "scan_outputs",
    "spends_future_segwit",
]
