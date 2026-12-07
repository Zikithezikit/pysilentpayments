"""The exception hierarchy callers rely on."""

import pytest

import pysilentpayments as sp
from pysilentpayments import _validation, raw


def test_every_error_derives_from_the_base_class() -> None:
    errors = [
        sp.InternalError,
        sp.InvalidAddressError,
        sp.InvalidArgumentError,
        sp.InvalidInputError,
        sp.InvalidKeyError,
        sp.InvalidLabelError,
        sp.InvalidTypeError,
    ]
    assert all(issubclass(error, sp.SilentPaymentsError) for error in errors)


def test_errors_are_also_the_builtin_ones() -> None:
    assert issubclass(sp.InvalidTypeError, TypeError)
    assert issubclass(sp.InvalidArgumentError, ValueError)
    argument_errors = (
        sp.InvalidAddressError,
        sp.InvalidInputError,
        sp.InvalidKeyError,
        sp.InvalidLabelError,
    )
    for error in argument_errors:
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


def test_require_bytes_at_most() -> None:
    for value in (b"", b"a", b"ab"):
        assert _validation.require_bytes_at_most("script", value, 2) == value
    with pytest.raises(sp.InvalidArgumentError, match="script must be at most 2 bytes long"):
        _validation.require_bytes_at_most("script", b"abc", 2)
    for not_bytes in ("ab", bytearray(b"ab"), None):
        with pytest.raises(sp.InvalidTypeError, match="script must be bytes"):
            _validation.require_bytes_at_most("script", not_bytes, 2)


def test_require_bytes_sequence() -> None:
    assert _validation.require_bytes_sequence("witness", [], 2) == []
    assert _validation.require_bytes_sequence("witness", [b"a", b"bc"], 2) == [b"a", b"bc"]
    assert _validation.require_bytes_sequence("witness", (b"a",), 2) == (b"a",)
    for not_a_sequence in (b"ab", "ab", None, {b"a"}, iter([b"a"])):
        with pytest.raises(sp.InvalidTypeError, match="witness must be a list or tuple"):
            _validation.require_bytes_sequence("witness", not_a_sequence, 2)
    with pytest.raises(sp.InvalidArgumentError, match="witness must have at most 2 items"):
        _validation.require_bytes_sequence("witness", [b"", b"", b""], 2)
    with pytest.raises(sp.InvalidArgumentError, match=r"witness\[1\] must be at most 2 bytes"):
        _validation.require_bytes_sequence("witness", [b"", b"abc"], 2)
    with pytest.raises(sp.InvalidTypeError, match=r"witness\[0\] must be bytes"):
        _validation.require_bytes_sequence("witness", ["a", b"b"], 2)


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
        raw.create_label(secret, 0)
    assert secret.hex() not in str(caught.value)
    assert repr(secret) not in str(caught.value)
