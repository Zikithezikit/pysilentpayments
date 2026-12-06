"""The Secret wrapper: what it shows, how it compares, and what it refuses."""

import copy
import pickle
from typing import Any

import bip352
import pytest

import pysilentpayments as sp
from pysilentpayments import raw

KEY = bip352.secret_key(7)
OTHER_KEY = bip352.secret_key(8)
REDACTED = "Secret(<redacted>)"


def shows_nothing_of(text: str, value: bytes) -> bool:
    return value.hex() not in text and repr(value) not in text


def test_bytes_give_the_value_back() -> None:
    assert bytes(sp.Secret(KEY)) == KEY


def test_the_repr_hides_the_value() -> None:
    secret = sp.Secret(KEY)
    assert repr(secret) == REDACTED
    assert str(secret) == REDACTED
    assert f"{secret}" == REDACTED
    assert repr([secret]) == f"[{REDACTED}]"


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_a_secret_cannot_be_pickled(protocol: int) -> None:
    with pytest.raises(sp.InvalidTypeError, match="cannot be pickled"):
        pickle.dumps(sp.Secret(KEY), protocol=protocol)


def test_a_secret_cannot_be_copied() -> None:
    for function in (copy.copy, copy.deepcopy):
        with pytest.raises(sp.InvalidTypeError, match="cannot be pickled or copied"):
            function(sp.Secret(KEY))


def test_secrets_compare_by_value() -> None:
    assert sp.Secret(KEY) == sp.Secret(KEY)
    assert sp.Secret(KEY) != sp.Secret(OTHER_KEY)
    # Never equal to the bare bytes, in either order.
    assert sp.Secret(KEY) != KEY
    assert sp.Secret(KEY).__eq__(KEY) is NotImplemented


def test_a_secret_is_not_hashable() -> None:
    secret: Any = sp.Secret(KEY)
    with pytest.raises(TypeError, match="unhashable"):
        hash(secret)
    with pytest.raises(TypeError, match="unhashable"):
        _ = {secret}


def test_the_public_key_is_that_of_the_reference() -> None:
    assert sp.Secret(KEY).public_key() == bip352.public_key(7)
    with pytest.raises(sp.InvalidKeyError, match="zero or not below the group order"):
        sp.Secret(bytes(len(KEY))).public_key()


def test_bad_values_are_refused() -> None:
    with pytest.raises(sp.InvalidTypeError, match="value must be bytes"):
        sp.Secret(bytearray(KEY))  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match="value must be 32 bytes long"):
        sp.Secret(KEY + b"\x00")


def test_types_that_hold_a_secret_neither_show_nor_pickle_it() -> None:
    label_tweak = raw.create_label(KEY, 1)[1]
    holders: list[object] = [
        sp.Receiver(sp.Secret(KEY), bip352.public_key(9), "sp", labels=(0, 1)),
        sp.FoundOutput(bip352.public_key(10)[1:], sp.Secret(KEY), None),
        sp.SenderInput(sp.Outpoint("ab" * 32, 0), b"", sp.Secret(KEY)),
    ]
    for holder in holders:
        assert REDACTED in repr(holder)
        assert shows_nothing_of(repr(holder), KEY)
        assert shows_nothing_of(repr(holder), label_tweak)
        with pytest.raises(sp.InvalidTypeError, match="cannot be pickled"):
            pickle.dumps(holder)


def test_an_input_without_a_secret_key_can_be_pickled() -> None:
    sender_input = sp.SenderInput(sp.Outpoint("ab" * 32, 0), b"", None)
    assert pickle.loads(pickle.dumps(sender_input)) == sender_input  # noqa: S301
