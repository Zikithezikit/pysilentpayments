"""Bitcoin Silent Payments (BIP-352) on top of libsecp256k1."""

from . import raw
from ._address import HRP_MAINNET, HRP_TESTNET, SilentPaymentAddress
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
from ._receiver import FoundOutput, Receiver
from ._secret import Secret
from ._sender import SenderInput, create_outputs
from ._transaction import Outpoint, Transaction, TxInput

__version__ = version()

__all__ = [
    "CHANGE_LABEL_M",
    "HRP_MAINNET",
    "HRP_TESTNET",
    "K_MAX",
    "MAX_ADDRESS_LENGTH",
    "FoundOutput",
    "InternalError",
    "InvalidAddressError",
    "InvalidArgumentError",
    "InvalidInputError",
    "InvalidKeyError",
    "InvalidLabelError",
    "InvalidTypeError",
    "NoEligibleInputsError",
    "Outpoint",
    "OutputCreationError",
    "Receiver",
    "RecipientLimitError",
    "Secret",
    "SenderInput",
    "SilentPaymentAddress",
    "SilentPaymentsError",
    "Transaction",
    "TxInput",
    "__version__",
    "create_outputs",
    "raw",
]
