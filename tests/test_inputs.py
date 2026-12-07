"""Input public keys against the vectors, the reference and the BIP's rules."""

from typing import Any

import bip352
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import pysilentpayments as sp
from pysilentpayments import _native, raw

# BIP-341: the x coordinate of the point H, and the first byte of an annex.
NUMS_H = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
ANNEX_TAG = 0x50
LEAF_VERSION = 0xC0
CONTROL_NODE_SIZE = 32
CONTROL_MAX_NODES = 128

MAX_SCRIPT_SIZE = 10_000
MAX_WITNESS_SIZE = 4_000_000

SIGNATURE = bytes([0x30]) * 71
SCHNORR_SIGNATURE = bytes([0x33]) * 64


def push(data: bytes) -> bytes:
    """Push at most 75 bytes: the length, then the data."""
    assert len(data) <= 75
    return bytes([len(data)]) + data


def p2pkh(key_hash: bytes) -> bytes:
    return bytes.fromhex("76a914") + key_hash + bytes.fromhex("88ac")


def p2sh(script_hash: bytes) -> bytes:
    return bytes.fromhex("a914") + script_hash + bytes.fromhex("87")


def p2wpkh(key_hash: bytes) -> bytes:
    return bytes.fromhex("0014") + key_hash


def p2tr(output_key: bytes) -> bytes:
    return bytes.fromhex("5120") + output_key


def control_block(internal_key: bytes, nodes: int) -> bytes:
    return bytes([LEAF_VERSION]) + internal_key + bytes([0xAB]) * (nodes * CONTROL_NODE_SIZE)


def hash160(data: bytes) -> bytes:
    digest: bytes = bip352.load_reference().hash160(data)
    return digest


def reference_pubkey(script_sig: bytes, witness: list[bytes], script_pubkey: bytes) -> bytes | None:
    """Run the reference's get_pubkey_from_input on one input."""
    reference = bip352.load_reference()
    txinwitness = reference.CTxInWitness()
    txinwitness.scriptWitness.stack = list(witness)
    vin = reference.VinInfo(scriptSig=script_sig, txinwitness=txinwitness, prevout=script_pubkey)
    point = reference.get_pubkey_from_input(vin)
    if point.infinity:
        return None
    compressed: bytes = point.to_bytes_compressed()
    return compressed


def vector_inputs(direction: str) -> list[tuple[list[dict[str, Any]], dict[str, Any]]]:
    return [
        (test["given"]["vin"], test["expected"])
        for case in bip352.load_vectors()
        for test in case[direction]
    ]


def extract_from_vector(vin: dict[str, Any]) -> bytes | None:
    reference = bip352.load_reference()
    witness = reference.CTxInWitness().deserialize(reference.from_hex(vin["txinwitness"]))
    return raw.extract_input_pubkey(
        bytes.fromhex(vin["scriptSig"]),
        witness.scriptWitness.stack,
        bytes.fromhex(vin["prevout"]["scriptPubKey"]["hex"]),
    )


@pytest.fixture(scope="module")
def key() -> bytes:
    compressed: bytes = (7 * bip352.load_reference().G).to_bytes_compressed()
    return compressed


def test_input_pub_keys_match_in_every_sending_vector() -> None:
    cases = vector_inputs("sending")
    assert len(cases) == 31
    for vins, expected in cases:
        keys = [extract_from_vector(vin) for vin in vins]
        assert [key.hex() for key in keys if key is not None] == expected["input_pub_keys"]


def test_secret_keys_match_the_eligible_inputs_of_every_sending_vector() -> None:
    reference = bip352.load_reference()
    eligible = 0
    for vins, _ in vector_inputs("sending"):
        for vin in vins:
            script_pubkey = bytes.fromhex(vin["prevout"]["scriptPubKey"]["hex"])
            secret_key = bytes.fromhex(vin["private_key"])
            if extract_from_vector(vin) is None:
                with pytest.raises(sp.InvalidKeyError, match="does not match the scriptPubKey"):
                    _native.match_secret_key(script_pubkey, secret_key)
                continue
            eligible += 1
            taproot = reference.is_p2tr(script_pubkey)
            assert _native.match_secret_key(script_pubkey, secret_key) is taproot
    assert eligible == 56


def test_the_inputs_of_the_receiving_vectors_agree_with_the_reference() -> None:
    reference = bip352.load_reference()
    cases = vector_inputs("receiving")
    assert len(cases) == 32
    for vins, _ in cases:
        for vin in vins:
            witness = reference.CTxInWitness().deserialize(reference.from_hex(vin["txinwitness"]))
            expected = reference_pubkey(
                bytes.fromhex(vin["scriptSig"]),
                witness.scriptWitness.stack,
                bytes.fromhex(vin["prevout"]["scriptPubKey"]["hex"]),
            )
            assert extract_from_vector(vin) == expected


def build_inputs(
    secret: int, noise: tuple[bytes, bytes], nodes: int, *, annex: bool
) -> dict[str, tuple[bytes, list[bytes], bytes]]:
    """Make `(script_sig, witness, script_pubkey)` for each kind of input."""
    point = secret * bip352.load_reference().G
    key: bytes = point.to_bytes_compressed()
    uncompressed: bytes = point.to_bytes_uncompressed()
    redeem_script = p2wpkh(hash160(key))
    other_script = bytes([0x51]) + noise[0][:21].ljust(21, b"\x51")
    random_output_key = noise[0].ljust(32, b"\x01")[:32]
    tail = [bytes([ANNEX_TAG]) + noise[0]] if annex else []
    return {
        "p2pkh": (push(SIGNATURE) + push(key), [], p2pkh(hash160(key))),
        "p2pkh malleated": (noise[0] + push(key) + noise[1], [], p2pkh(hash160(key))),
        "p2pkh uncompressed": (
            push(SIGNATURE) + push(uncompressed),
            [],
            p2pkh(hash160(uncompressed)),
        ),
        "p2wpkh": (b"", [SIGNATURE, key], redeem_script),
        "p2wpkh uncompressed": (b"", [SIGNATURE, uncompressed], p2wpkh(hash160(uncompressed))),
        "p2sh-p2wpkh": (push(redeem_script), [SIGNATURE, key], p2sh(hash160(redeem_script))),
        "p2sh other": (push(other_script), [SIGNATURE, key], p2sh(hash160(other_script))),
        "p2tr key path": (b"", [SCHNORR_SIGNATURE, *tail], p2tr(key[1:])),
        "p2tr script path": (
            b"",
            [noise[1], control_block(key[1:], nodes), *tail],
            p2tr(key[1:]),
        ),
        "p2tr script path with H": (
            b"",
            [noise[1], control_block(NUMS_H, nodes), *tail],
            p2tr(key[1:]),
        ),
        "p2tr random output key": (b"", [SCHNORR_SIGNATURE, *tail], p2tr(random_output_key)),
        "other": (noise[0], [noise[1], key], noise[1]),
    }


@settings(max_examples=40, deadline=None)
@given(
    secret=st.integers(min_value=1, max_value=2**64),
    noise=st.tuples(st.binary(max_size=40), st.binary(max_size=40)),
    nodes=st.integers(min_value=0, max_value=3),
    annex=st.booleans(),
)
def test_agrees_with_the_reference(
    *, secret: int, noise: tuple[bytes, bytes], nodes: int, annex: bool
) -> None:
    inputs = build_inputs(secret, noise, nodes, annex=annex)
    assert len(inputs) == 12
    for script_sig, witness, script_pubkey in inputs.values():
        expected = reference_pubkey(script_sig, witness, script_pubkey)
        assert raw.extract_input_pubkey(script_sig, witness, script_pubkey) == expected
        assert raw.extract_input_pubkey(script_sig, tuple(witness), script_pubkey) == expected


def test_each_kind_of_input_gives_the_expected_key(key: bytes) -> None:
    even = b"\x02" + key[1:]
    expected = {
        "p2pkh": key,
        "p2pkh malleated": key,
        "p2pkh uncompressed": None,
        "p2wpkh": key,
        "p2wpkh uncompressed": None,
        "p2sh-p2wpkh": key,
        "p2sh other": None,
        "p2tr key path": even,
        "p2tr script path": even,
        "p2tr script path with H": None,
    }
    for annex in (False, True):
        inputs = build_inputs(7, (b"", b"\x51"), 1, annex=annex)
        for kind, result in expected.items():
            assert raw.extract_input_pubkey(*inputs[kind]) == result, kind


def test_a_taproot_key_is_returned_with_the_even_prefix() -> None:
    reference = bip352.load_reference()
    odd = next(
        point
        for point in (secret * reference.G for secret in range(1, 20))
        if point.to_bytes_compressed()[0] == 0x03
    )
    x_only: bytes = odd.to_bytes_xonly()
    assert raw.extract_input_pubkey(b"", [SCHNORR_SIGNATURE], p2tr(x_only)) == b"\x02" + x_only


def test_the_largest_control_block_is_accepted(key: bytes) -> None:
    witness = [b"\x51", control_block(key[1:], CONTROL_MAX_NODES)]
    assert raw.extract_input_pubkey(b"", witness, p2tr(key[1:])) == b"\x02" + key[1:]


def test_a_control_block_of_an_impossible_size_is_an_error(key: bytes) -> None:
    script_pubkey = p2tr(key[1:])
    bad_blocks = [
        b"",
        control_block(key[1:], 0)[:-1],
        control_block(key[1:], 1) + b"\x00",
        control_block(key[1:], CONTROL_MAX_NODES + 1),
    ]
    for block in bad_blocks:
        with pytest.raises(sp.InvalidInputError, match="control block has an invalid size"):
            raw.extract_input_pubkey(b"", [b"\x51", block], script_pubkey)
        with pytest.raises(sp.InvalidInputError, match="control block has an invalid size"):
            raw.extract_input_pubkey(b"", [b"\x51", block, bytes([ANNEX_TAG])], script_pubkey)


def test_extract_refuses_bad_arguments(key: bytes) -> None:
    script_pubkey = p2wpkh(hash160(key))
    witness = [SIGNATURE, key]
    with pytest.raises(sp.InvalidTypeError, match="script_sig must be bytes"):
        raw.extract_input_pubkey("", witness, script_pubkey)  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidTypeError, match="script_pubkey must be bytes"):
        raw.extract_input_pubkey(b"", witness, script_pubkey.hex())  # type: ignore[arg-type]
    for not_a_list in (key, "witness", None, iter(witness)):
        with pytest.raises(sp.InvalidTypeError, match="witness must be a list or tuple"):
            raw.extract_input_pubkey(b"", not_a_list, script_pubkey)  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidTypeError, match=r"witness\[1\] must be bytes"):
        raw.extract_input_pubkey(b"", [SIGNATURE, key.hex()], script_pubkey)  # type: ignore[list-item]


def test_extract_refuses_sizes_above_the_limits(key: bytes) -> None:
    script_pubkey = p2wpkh(hash160(key))
    assert raw.extract_input_pubkey(bytes(MAX_SCRIPT_SIZE), [SIGNATURE, key], script_pubkey) == key
    assert raw.extract_input_pubkey(b"", [], bytes(MAX_SCRIPT_SIZE)) is None
    with pytest.raises(sp.InvalidArgumentError, match="script_sig must be at most 10000 bytes"):
        raw.extract_input_pubkey(bytes(MAX_SCRIPT_SIZE + 1), [], script_pubkey)
    with pytest.raises(sp.InvalidArgumentError, match="script_pubkey must be at most 10000 bytes"):
        raw.extract_input_pubkey(b"", [], bytes(MAX_SCRIPT_SIZE + 1))
    with pytest.raises(sp.InvalidArgumentError, match=r"witness\[0\] must be at most 4000000"):
        raw.extract_input_pubkey(b"", [bytes(MAX_WITNESS_SIZE + 1), key], script_pubkey)
    with pytest.raises(sp.InvalidArgumentError, match="witness must have at most 4000000 items"):
        raw.extract_input_pubkey(b"", [b""] * (MAX_WITNESS_SIZE + 1), script_pubkey)


def test_the_limits_are_the_ones_of_the_compiled_module() -> None:
    assert _native.MAX_SCRIPT_SIZE == MAX_SCRIPT_SIZE
    assert _native.MAX_WITNESS_SIZE == MAX_WITNESS_SIZE


def witness_program(version_opcode: int, size: int) -> bytes:
    return bytes([version_opcode, size]) + bytes(size)


def test_spends_future_segwit() -> None:
    op_2, op_16 = 0x52, 0x60
    for version_opcode in range(op_2, op_16 + 1):
        for size in (2, 20, 32, 40):
            assert raw.spends_future_segwit(witness_program(version_opcode, size))
    not_future = [
        b"",
        witness_program(0x00, 20),
        witness_program(0x00, 32),
        witness_program(0x51, 32),
        witness_program(op_2, 1),
        witness_program(op_2, 41),
        witness_program(op_16 + 1, 32),
        witness_program(op_2, 32) + b"\x00",
        witness_program(op_2, 32)[:-1],
        p2pkh(bytes(20)),
        p2sh(bytes(20)),
    ]
    for script_pubkey in not_future:
        assert not raw.spends_future_segwit(script_pubkey)


def test_spends_future_segwit_refuses_bad_arguments() -> None:
    with pytest.raises(sp.InvalidTypeError, match="script_pubkey must be bytes"):
        raw.spends_future_segwit("5220")  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match="script_pubkey must be at most 10000 bytes"):
        raw.spends_future_segwit(bytes(MAX_SCRIPT_SIZE + 1))
    assert not raw.spends_future_segwit(bytes(MAX_SCRIPT_SIZE))


def test_the_compiled_module_checks_again(key: bytes) -> None:
    script_pubkey = p2wpkh(hash160(key))
    too_long = bytes(MAX_SCRIPT_SIZE + 1)
    huge = bytes(MAX_WITNESS_SIZE + 1)
    bad_calls: list[tuple[bytes, bytes, int, bytes, bytes]] = [
        (too_long, script_pubkey, 0, b"", b""),
        (b"", too_long, 0, b"", b""),
        (b"", script_pubkey, 1, huge, b""),
        (b"", script_pubkey, 2, key, huge),
        (b"", script_pubkey, MAX_WITNESS_SIZE + 1, key, SIGNATURE),
    ]
    for arguments in bad_calls:
        with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
            _native.extract_input_pubkey(*arguments)
    with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
        _native.spends_future_segwit(too_long)
    secret_key = bip352.secret_key(7)
    with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
        _native.match_secret_key(too_long, secret_key)
    with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
        _native.match_secret_key(script_pubkey, bytes(31))
    with pytest.raises(sp.InvalidKeyError, match="zero or not below the group order"):
        _native.match_secret_key(script_pubkey, bytes(32))
    assert _native.match_secret_key(script_pubkey, secret_key) is False
    assert _native.extract_input_pubkey(b"", script_pubkey, 2, key, SIGNATURE) == key
