"""Outpoints, inputs and transactions of the typed API."""

import dataclasses

import bip352
import pytest

import pysilentpayments as sp
from pysilentpayments import _native

TXID = "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d"
MAX_SCRIPT_SIZE = 10_000
MAX_WITNESS_SIZE = 4_000_000
MAX_INPUTS = 4_000_000 // (4 * 41)
# The smallest output: eight bytes of amount and an empty script with its length byte.
MAX_OUTPUTS = 4_000_000 // (4 * 9)
UINT32_MAX = 2**32 - 1
# OP_2 and a push of 32 bytes: SegWit version 2.
FUTURE_SEGWIT = bytes.fromhex("5220") + bytes(32)


def test_outpoints_serialize_as_in_the_vectors() -> None:
    count = 0
    for case in bip352.load_vectors():
        for test in case["sending"] + case["receiving"]:
            for vin in test["given"]["vin"]:
                outpoint = sp.Outpoint(vin["txid"], vin["vout"])
                assert outpoint.serialize() == bip352.outpoint(vin["txid"], vin["vout"])
                count += 1
    assert count > 0


def test_a_txid_is_kept_in_lower_case() -> None:
    assert sp.Outpoint(TXID.upper(), 1) == sp.Outpoint(TXID, 1)
    assert sp.Outpoint(TXID.upper(), 1).txid == TXID


def test_the_largest_output_index_is_accepted() -> None:
    assert sp.Outpoint(TXID, UINT32_MAX).serialize()[-4:] == b"\xff\xff\xff\xff"


def test_bad_outpoints_are_refused() -> None:
    with pytest.raises(sp.InvalidTypeError, match="txid must be str"):
        sp.Outpoint(bytes.fromhex(TXID), 0)  # type: ignore[arg-type]
    for txid in (TXID[:-2], TXID + "00", "zz" + TXID[2:], " " + TXID[1:], "\u0661" + TXID[1:]):
        with pytest.raises(sp.InvalidArgumentError, match="txid must be 64 hexadecimal digits"):
            sp.Outpoint(txid, 0)
    with pytest.raises(sp.InvalidTypeError, match="vout must be int"):
        sp.Outpoint(TXID, vout=True)
    for vout in (-1, UINT32_MAX + 1):
        with pytest.raises(sp.InvalidArgumentError, match="vout must be between"):
            sp.Outpoint(TXID, vout)


def test_the_types_are_frozen() -> None:
    outpoint = sp.Outpoint(TXID, 0)
    with pytest.raises(dataclasses.FrozenInstanceError):
        outpoint.vout = 1  # type: ignore[misc]
    tx_input = sp.TxInput(outpoint, b"")
    with pytest.raises(dataclasses.FrozenInstanceError):
        tx_input.script_sig = b"\x00"  # type: ignore[misc]


def test_a_witness_list_becomes_a_tuple() -> None:
    tx_input = sp.TxInput(sp.Outpoint(TXID, 0), b"", witness=[b"\x01", b""])  # type: ignore[arg-type]
    assert tx_input.witness == (b"\x01", b"")


def test_bad_inputs_are_refused() -> None:
    outpoint = sp.Outpoint(TXID, 0)
    with pytest.raises(sp.InvalidTypeError, match="outpoint must be Outpoint"):
        sp.TxInput(bip352.outpoint(TXID, 0), b"")  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidTypeError, match="script_pubkey must be bytes"):
        sp.TxInput(outpoint, "0014")  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match="script_pubkey must be at most 10000"):
        sp.TxInput(outpoint, bytes(MAX_SCRIPT_SIZE + 1))
    with pytest.raises(sp.InvalidArgumentError, match="script_sig must be at most 10000"):
        sp.TxInput(outpoint, b"", bytes(MAX_SCRIPT_SIZE + 1))
    with pytest.raises(sp.InvalidTypeError, match="witness must be a list or tuple"):
        sp.TxInput(outpoint, b"", witness=b"")  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidTypeError, match=r"witness\[1\] must be bytes"):
        sp.TxInput(outpoint, b"", witness=(b"", ""))  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match=r"witness\[0\] must be at most"):
        sp.TxInput(outpoint, b"", witness=(bytes(MAX_WITNESS_SIZE + 1),))
    longest = sp.TxInput(outpoint, bytes(MAX_SCRIPT_SIZE), bytes(MAX_SCRIPT_SIZE))
    assert len(longest.script_sig) == MAX_SCRIPT_SIZE


def test_bad_transactions_are_refused() -> None:
    tx_input = sp.TxInput(sp.Outpoint(TXID, 0), b"")
    with pytest.raises(sp.InvalidArgumentError, match="inputs must not be empty"):
        sp.Transaction((), ())
    with pytest.raises(sp.InvalidTypeError, match="inputs must be a list or tuple"):
        sp.Transaction(tx_input, ())  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidTypeError, match=r"inputs\[1\] must be TxInput"):
        sp.Transaction((tx_input, sp.Outpoint(TXID, 1)), ())  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match=f"inputs must have at most {MAX_INPUTS}"):
        sp.Transaction((tx_input,) * (MAX_INPUTS + 1), ())
    with pytest.raises(sp.InvalidTypeError, match="outputs must be a list or tuple"):
        sp.Transaction((tx_input,), b"")  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match=f"outputs must have at most {MAX_OUTPUTS}"):
        sp.Transaction((tx_input,), (b"",) * (MAX_OUTPUTS + 1))
    with pytest.raises(sp.InvalidArgumentError, match=r"outputs\[0\] must be at most 10000"):
        sp.Transaction((tx_input,), (bytes(MAX_SCRIPT_SIZE + 1),))
    transaction = sp.Transaction([tx_input], [b""] * MAX_OUTPUTS)  # type: ignore[arg-type]
    assert isinstance(transaction.inputs, tuple)
    assert isinstance(transaction.outputs, tuple)


def test_the_limits_are_the_ones_of_the_compiled_module() -> None:
    assert _native.MAX_OUTPUTS == MAX_OUTPUTS


def test_tweak_data_of_every_receiving_vector() -> None:
    cases = bip352.receiving_cases()
    assert len(cases) == 32
    for comment, data, expected in cases:
        tweak_data = bip352.typed_transaction(data).tweak_data()
        assert (tweak_data.hex() if tweak_data else None) == expected["tweak"], comment


def test_a_transaction_that_spends_future_segwit_has_no_tweak_data() -> None:
    _, data, _ = bip352.receiving_cases()[0]
    transaction = bip352.typed_transaction(data)
    assert transaction.tweak_data() is not None
    future = sp.TxInput(sp.Outpoint(TXID, 0), FUTURE_SEGWIT, witness=(bytes(64),))
    spending = sp.Transaction((*transaction.inputs, future), transaction.outputs)
    assert spending.tweak_data() is None


def test_only_taproot_outputs_are_scanned() -> None:
    _, data, _ = bip352.receiving_cases()[0]
    transaction = bip352.typed_transaction(data)
    (output,) = transaction.outputs
    receiver = sp.Receiver(
        sp.Secret(bytes.fromhex(data["key_material"]["scan_priv_key"])),
        bip352.public_key(int(data["key_material"]["spend_priv_key"], 16)),
        "sp",
    )
    assert len(receiver.scan(transaction)) == 1
    # The same key behind another script, or with one byte more, is not an output to check.
    for script in (bytes.fromhex("5121") + output[2:], output + b"\x00", output[1:]):
        assert receiver.scan(sp.Transaction(transaction.inputs, (script,))) == []
