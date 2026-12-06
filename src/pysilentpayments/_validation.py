"""Argument checks shared by the public functions.

Every public function calls these before it hands anything to the compiled
module, so a caller's mistake surfaces as a typed error here.
"""

from ._errors import InvalidArgumentError, InvalidTypeError

UINT32_MAX = 2**32 - 1


def require_bytes(name: str, value: object, length: int) -> bytes:
    """Return `value` if it is a `bytes` object of exactly `length` bytes."""
    if not isinstance(value, bytes):
        raise InvalidTypeError(f"{name} must be bytes, not {type(value).__name__}")
    if len(value) != length:
        raise InvalidArgumentError(f"{name} must be {length} bytes long")
    return value


def require_str(name: str, value: object) -> str:
    """Return `value` if it is a `str`."""
    if not isinstance(value, str):
        raise InvalidTypeError(f"{name} must be str, not {type(value).__name__}")
    return value


def require_uint32(name: str, value: object) -> int:
    """Return `value` if it is an `int` that fits in 32 unsigned bits."""
    # bool is a subclass of int, and True is not a label number.
    if not isinstance(value, int) or isinstance(value, bool):
        raise InvalidTypeError(f"{name} must be int, not {type(value).__name__}")
    if not 0 <= value <= UINT32_MAX:
        raise InvalidArgumentError(f"{name} must be between 0 and 2**32 - 1")
    return value
