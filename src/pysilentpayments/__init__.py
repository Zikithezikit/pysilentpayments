"""Bitcoin Silent Payments (BIP-352) on top of libsecp256k1."""

from ._address import HRP_MAINNET, HRP_TESTNET, decode_address, encode_address
from ._errors import (
    InternalError,
    InvalidAddressError,
    InvalidArgumentError,
    InvalidInputError,
    InvalidKeyError,
    InvalidLabelError,
    InvalidTypeError,
    NoEligibleInputsError,
    OutputCreationError,
    RecipientLimitError,
    SilentPaymentsError,
)
from ._inputs import extract_input_pubkey, spends_future_segwit
from ._labels import CHANGE_LABEL_M, create_label, create_labeled_spend_pubkey
from ._light_client import create_candidate_outputs, create_tweak_data
from ._native import K_MAX, MAX_ADDRESS_LENGTH, version
from ._receiving import scan_outputs
from ._sending import create_outputs

__version__ = version()

__all__ = [
    "CHANGE_LABEL_M",
    "HRP_MAINNET",
    "HRP_TESTNET",
    "K_MAX",
    "MAX_ADDRESS_LENGTH",
    "InternalError",
    "InvalidAddressError",
    "InvalidArgumentError",
    "InvalidInputError",
    "InvalidKeyError",
    "InvalidLabelError",
    "InvalidTypeError",
    "NoEligibleInputsError",
    "OutputCreationError",
    "RecipientLimitError",
    "SilentPaymentsError",
    "__version__",
    "create_candidate_outputs",
    "create_label",
    "create_labeled_spend_pubkey",
    "create_outputs",
    "create_tweak_data",
    "decode_address",
    "encode_address",
    "extract_input_pubkey",
    "scan_outputs",
    "spends_future_segwit",
]
