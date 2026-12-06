"""Labels against the receiving vectors, the reference and the rules for keys."""

from typing import Any

import bip352
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import pysilentpayments as sp
from pysilentpayments import _native, raw

UINT32_MAX = 2**32 - 1
# The order n of the secp256k1 group (SEC 2, section 2.4.1).
GROUP_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def receiving_cases() -> list[dict[str, Any]]:
    return [receiving for case in bip352.load_vectors() for receiving in case["receiving"]]


def public_key(secret_key: bytes) -> bytes:
    reference = bip352.load_reference()
    point = reference.Scalar.from_bytes_checked(secret_key) * reference.G
    compressed: bytes = point.to_bytes_compressed()
    return compressed


def negated(pubkey: bytes) -> bytes:
    """Return the negation of a point: the same x coordinate with the other parity."""
    return bytes([pubkey[0] ^ 1]) + pubkey[1:]


@pytest.fixture(scope="module")
def scan_key() -> bytes:
    return bytes.fromhex(receiving_cases()[0]["given"]["key_material"]["scan_priv_key"])


@pytest.fixture(scope="module")
def spend_pubkey() -> bytes:
    return public_key(
        bytes.fromhex(receiving_cases()[0]["given"]["key_material"]["spend_priv_key"])
    )


def test_every_labeled_address_in_the_vectors_is_reproduced() -> None:
    reference = bip352.load_reference()
    labels_checked = 0
    for receiving in receiving_cases():
        keys = receiving["given"]["key_material"]
        scan_key = bytes.fromhex(keys["scan_priv_key"])
        scan_pubkey = public_key(scan_key)
        spend_pubkey = public_key(bytes.fromhex(keys["spend_priv_key"]))
        unlabeled, *labeled = receiving["expected"]["addresses"]
        assert raw.encode_address(scan_pubkey, spend_pubkey, "sp") == unlabeled
        assert len(labeled) == len(receiving["given"]["labels"])

        for m, address in zip(receiving["given"]["labels"], labeled, strict=True):
            label, label_tweak = raw.create_label(scan_key, m)
            expected_tweak = reference.generate_label(
                reference.Scalar.from_bytes_checked(scan_key), m
            )
            assert label_tweak == expected_tweak.to_bytes()
            assert label == public_key(label_tweak)
            labeled_spend_pubkey = raw.create_labeled_spend_pubkey(spend_pubkey, label)
            assert raw.encode_address(scan_pubkey, labeled_spend_pubkey, "sp") == address
            labels_checked += 1
    assert labels_checked == 15


@settings(max_examples=25, deadline=None)
@given(
    scan_secret=st.integers(min_value=1, max_value=GROUP_ORDER - 1),
    spend_secret=st.integers(min_value=1, max_value=GROUP_ORDER - 1),
    m=st.one_of(
        st.integers(min_value=0, max_value=UINT32_MAX), st.sampled_from([0, 1, UINT32_MAX])
    ),
)
def test_agrees_with_the_reference(scan_secret: int, spend_secret: int, m: int) -> None:
    reference = bip352.load_reference()
    scan_scalar = reference.Scalar(scan_secret)
    spend_point = spend_secret * reference.G

    label, label_tweak = raw.create_label(scan_scalar.to_bytes(), m)
    expected_tweak = reference.generate_label(scan_scalar, m)
    assert label_tweak == expected_tweak.to_bytes()
    assert label == (expected_tweak * reference.G).to_bytes_compressed()

    labeled = raw.create_labeled_spend_pubkey(spend_point.to_bytes_compressed(), label)
    assert labeled == (spend_point + expected_tweak * reference.G).to_bytes_compressed()


def test_the_change_label_is_number_zero(scan_key: bytes) -> None:
    assert sp.CHANGE_LABEL_M == 0
    reference = bip352.load_reference()
    expected = reference.generate_label(reference.Scalar.from_bytes_checked(scan_key), 0)
    assert raw.create_label(scan_key, sp.CHANGE_LABEL_M)[1] == expected.to_bytes()


def test_labels_differ_by_number_and_by_scan_key(scan_key: bytes) -> None:
    other_key = bytes(31) + b"\x01"
    labels = {
        raw.create_label(scan_key, 0),
        raw.create_label(scan_key, 1),
        raw.create_label(scan_key, UINT32_MAX),
        raw.create_label(other_key, 0),
    }
    assert len(labels) == 4
    assert raw.create_label(scan_key, 1) == raw.create_label(scan_key, 1)


def test_create_label_refuses_bad_arguments(scan_key: bytes) -> None:
    for not_bytes in (scan_key.hex(), bytearray(scan_key), None):
        with pytest.raises(sp.InvalidTypeError, match="scan_key must be bytes"):
            raw.create_label(not_bytes, 0)  # type: ignore[arg-type]
    for wrong_length in (b"", scan_key[1:], scan_key + b"\x00"):
        with pytest.raises(sp.InvalidArgumentError, match="scan_key must be 32 bytes long"):
            raw.create_label(wrong_length, 0)
    for not_an_int in (True, 1.0, "1", None):
        with pytest.raises(sp.InvalidTypeError, match="m must be int"):
            raw.create_label(scan_key, not_an_int)  # type: ignore[arg-type]
    for out_of_range in (-1, UINT32_MAX + 1):
        with pytest.raises(sp.InvalidArgumentError, match="m must be between"):
            raw.create_label(scan_key, out_of_range)


def test_create_label_refuses_keys_outside_the_group() -> None:
    assert bip352.load_reference().GE.ORDER == GROUP_ORDER
    for value in (0, GROUP_ORDER, GROUP_ORDER + 1, 2**256 - 1):
        with pytest.raises(sp.InvalidKeyError, match="secret key is zero or not below") as caught:
            raw.create_label(value.to_bytes(32, "big"), 0)
        assert value.to_bytes(32, "big").hex() not in str(caught.value)
    largest = (GROUP_ORDER - 1).to_bytes(32, "big")
    assert len(raw.create_label(largest, 0)[0]) == 33


def test_labeled_spend_pubkey_refuses_bad_arguments(scan_key: bytes, spend_pubkey: bytes) -> None:
    label, _ = raw.create_label(scan_key, 1)
    with pytest.raises(sp.InvalidTypeError, match="spend_pubkey must be bytes"):
        raw.create_labeled_spend_pubkey(spend_pubkey.hex(), label)  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidTypeError, match="label must be bytes"):
        raw.create_labeled_spend_pubkey(spend_pubkey, 1)  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match="spend_pubkey must be 33 bytes long"):
        raw.create_labeled_spend_pubkey(spend_pubkey[1:], label)
    with pytest.raises(sp.InvalidArgumentError, match="label must be 33 bytes long"):
        raw.create_labeled_spend_pubkey(spend_pubkey, label[1:])


def test_labeled_spend_pubkey_refuses_what_is_not_a_point(
    scan_key: bytes, spend_pubkey: bytes
) -> None:
    label, _ = raw.create_label(scan_key, 1)
    not_a_point = b"\x02" + bytes(32)
    with pytest.raises(sp.InvalidKeyError, match="public key is not a compressed point"):
        raw.create_labeled_spend_pubkey(not_a_point, label)
    with pytest.raises(sp.InvalidLabelError, match="label is not a compressed point"):
        raw.create_labeled_spend_pubkey(spend_pubkey, not_a_point)
    with pytest.raises(sp.InvalidLabelError, match="label is not a compressed point"):
        raw.create_labeled_spend_pubkey(spend_pubkey, b"\x04" + label[1:])


def test_a_label_that_cancels_the_spend_key_is_refused(spend_pubkey: bytes) -> None:
    with pytest.raises(sp.InvalidLabelError, match="label cancels the spend public key"):
        raw.create_labeled_spend_pubkey(spend_pubkey, negated(spend_pubkey))
    # The same point twice is a doubling, which is fine.
    reference = bip352.load_reference()
    doubled = 2 * reference.GE.from_bytes_compressed(spend_pubkey)
    assert (
        raw.create_labeled_spend_pubkey(spend_pubkey, spend_pubkey) == doubled.to_bytes_compressed()
    )


def test_the_compiled_module_checks_again(scan_key: bytes, spend_pubkey: bytes) -> None:
    label, _ = raw.create_label(scan_key, 1)
    with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
        _native.create_label(scan_key[1:], 0)
    with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
        _native.create_labeled_spend_pubkey(spend_pubkey[1:], label)
    with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
        _native.create_labeled_spend_pubkey(spend_pubkey, label + b"\x00")
    with pytest.raises(TypeError):
        _native.create_label(scan_key, UINT32_MAX + 1)
