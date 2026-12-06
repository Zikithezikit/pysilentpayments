"""The exception hierarchy callers rely on."""

import pytest

import pysilentpayments as sp
from pysilentpayments import _validation


def test_every_error_derives_from_the_base_class() -> None:
    errors = [
        sp.InternalError,
        sp.InvalidAddressError,
        sp.InvalidArgumentError,
        sp.InvalidKeyError,
        sp.InvalidLabelError,
        sp.InvalidTypeError,
    ]
    assert all(issubclass(error, sp.SilentPaymentsError) for error in errors)


def test_errors_are_also_the_builtin_ones() -> None:
    assert issubclass(sp.InvalidTypeError, TypeError)
    assert issubclass(sp.InvalidArgumentError, ValueError)
    for error in (sp.InvalidAddressError, sp.InvalidKeyError, sp.InvalidLabelError):
        assert issubclass(error, sp.InvalidArgumentError)
    assert not issubclass(sp.InternalError, ValueError)


def test_require_bytes() -> None:
    assert _validation.require_bytes("key", b"\x01\x02", 2) == b"\x01\x02"
    for value in ("ab", bytearray(b"ab"), memoryview(b"ab"), None, 5):
        with pytest.raises(sp.InvalidTypeError, match="key must be bytes"):
            _validation.require_bytes("key", value, 2)
    for wrong_length in (b"", b"a", b"abc"):
        with pytest.raises(sp.InvalidArgumentError, match="key must be 2 bytes long"):
            _validation.require_bytes("key", wrong_length, 2)


def test_require_str() -> None:
    assert _validation.require_str("address", "sp1") == "sp1"
    for value in (b"sp1", None, 5):
        with pytest.raises(sp.InvalidTypeError, match="address must be str"):
            _validation.require_str("address", value)


def test_require_uint32() -> None:
    for value in (0, 1, 2**32 - 1):
        assert _validation.require_uint32("m", value) == value
    for value in (-1, 2**32, 2**64):
        with pytest.raises(sp.InvalidArgumentError, match="m must be between"):
            _validation.require_uint32("m", value)
    for not_an_int in (True, 1.0, "1", None, b"\x01"):
        with pytest.raises(sp.InvalidTypeError, match="m must be int"):
            _validation.require_uint32("m", not_an_int)


def test_messages_do_not_contain_the_value() -> None:
    secret = bytes(range(1, 32))
    with pytest.raises(sp.InvalidArgumentError) as caught:
        sp.create_label(secret, 0)
    assert secret.hex() not in str(caught.value)
    assert repr(secret) not in str(caught.value)
