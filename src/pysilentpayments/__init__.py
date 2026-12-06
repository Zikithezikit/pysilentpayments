"""Bitcoin Silent Payments (BIP-352) on top of libsecp256k1."""

from . import raw
from ._address import HRP_MAINNET, HRP_TESTNET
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
from ._labels import CHANGE_LABEL_M
from ._native import K_MAX, MAX_ADDRESS_LENGTH, version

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
    "raw",
]
