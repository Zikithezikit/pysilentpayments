"""Argument checks shared by the public functions.

Every public function calls these before it hands anything to the compiled
module, so a caller's mistake surfaces as a typed error here.
"""

from collections.abc import Sequence

from ._errors import InvalidArgumentError, InvalidTypeError

UINT32_MAX = 2**32 - 1


def require_bytes(name: str, value: object, length: int) -> bytes:
    """Return `value` if it is a `bytes` object of exactly `length` bytes."""
    if not isinstance(value, bytes):
        raise InvalidTypeError(f"{name} must be bytes, not {type(value).__name__}")
    if len(value) != length:
        raise InvalidArgumentError(f"{name} must be {length} bytes long")
    return value


def require_bytes_at_most(name: str, value: object, max_length: int) -> bytes:
    """Return `value` if it is a `bytes` object of at most `max_length` bytes."""
    if not isinstance(value, bytes):
        raise InvalidTypeError(f"{name} must be bytes, not {type(value).__name__}")
    if len(value) > max_length:
        raise InvalidArgumentError(f"{name} must be at most {max_length} bytes long")
    return value


def require_bytes_sequence(name: str, value: object, max_size: int) -> Sequence[bytes]:
    """Return `value` if it is a list or tuple of `bytes`.

    `max_size` bounds both the number of items and the length of each.
    """
    if not isinstance(value, (list, tuple)):
        raise InvalidTypeError(f"{name} must be a list or tuple, not {type(value).__name__}")
    if len(value) > max_size:
        raise InvalidArgumentError(f"{name} must have at most {max_size} items")
    for index, item in enumerate(value):
        require_bytes_at_most(f"{name}[{index}]", item, max_size)
    return value


def require_bytes_items(name: str, value: object, length: int, max_items: int) -> Sequence[bytes]:
    """Return `value` if it is a list or tuple of `bytes` objects of `length` bytes each."""
    if not isinstance(value, (list, tuple)):
        raise InvalidTypeError(f"{name} must be a list or tuple, not {type(value).__name__}")
    if len(value) > max_items:
        raise InvalidArgumentError(f"{name} must have at most {max_items} items")
    for index, item in enumerate(value):
        require_bytes(f"{name}[{index}]", item, length)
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
