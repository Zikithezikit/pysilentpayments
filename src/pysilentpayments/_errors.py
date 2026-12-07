"""The exceptions this package raises.

Messages name the argument and the rule it broke. They never contain the
value, which may be a secret key.
"""


class SilentPaymentsError(Exception):
    """Base class of every error raised by pysilentpayments."""


class InvalidTypeError(SilentPaymentsError, TypeError):
    """An argument has the wrong type."""


class InvalidArgumentError(SilentPaymentsError, ValueError):
    """An argument has the wrong length or is out of range."""


class InvalidKeyError(InvalidArgumentError):
    """A key is out of range, not a point on the curve, or not that of its input."""


class InvalidLabelError(InvalidArgumentError):
    """A label is not a point on the curve, or cannot be used with the given key."""


class InvalidAddressError(InvalidArgumentError):
    """A string is not a silent payment address this version can use."""


class InvalidInputError(InvalidArgumentError):
    """The data of a transaction input cannot belong to a valid transaction."""


class NoEligibleInputsError(InvalidArgumentError):
    """A transaction has no input that counts toward the shared secret."""


class RecipientLimitError(InvalidArgumentError):
    """More than `K_MAX` recipients of one transaction share a scan public key."""


class OutputCreationError(SilentPaymentsError):
    """No outputs can be made from these inputs.

    The secret keys of the inputs sum to zero. With independent random keys
    that does not happen by chance.
    """


class InternalError(SilentPaymentsError):
    """A check that should never fail did. Please report it."""
