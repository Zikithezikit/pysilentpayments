"""Public keys of secret keys, against the vectors and the reference."""

import bip352
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import pysilentpayments as sp
from pysilentpayments import _native, raw


def test_the_keys_of_the_vector_inputs() -> None:
    # The first case: the secret keys of its two P2PKH inputs, and the public
    # keys in their scriptSigs.
    send = bip352.load_vectors()[0]["sending"][0]
    secret_keys = [bytes.fromhex(vin["private_key"]) for vin in send["given"]["vin"]]
    pubkeys = [raw.create_public_key(key).hex() for key in secret_keys]
    assert pubkeys == send["expected"]["input_pub_keys"]


@settings(max_examples=20, deadline=None)
@given(st.integers(min_value=1, max_value=bip352.group_order() - 1))
def test_agrees_with_the_reference(value: int) -> None:
    assert raw.create_public_key(bip352.secret_key(value)) == bip352.public_key(value)


def test_keys_out_of_range_are_refused() -> None:
    for value in (0, bip352.group_order(), 2**256 - 1):
        with pytest.raises(sp.InvalidKeyError, match="zero or not below the group order"):
            raw.create_public_key(bip352.secret_key(value))


def test_create_public_key_refuses_bad_arguments() -> None:
    with pytest.raises(sp.InvalidTypeError, match="secret_key must be bytes"):
        raw.create_public_key(bytearray(32))  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match="secret_key must be 32 bytes long"):
        raw.create_public_key(bytes(33))
    with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
        _native.create_public_key(bytes(31))
