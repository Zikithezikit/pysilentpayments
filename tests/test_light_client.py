"""Tweak data and candidate outputs against the vectors, scanning and the reference."""

from typing import Any

import bip352
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import pysilentpayments as sp
from pysilentpayments import _native, _receiver, raw

OUTPOINT_SIZE = 36
TWEAK_DATA_SIZE = 33
UINT32_MAX = 2**32 - 1
# The limits of tests/test_receiving.py, and one spend public key per label
# plus the one without a label.
MAX_INPUTS = 4_000_000 // (4 * 41)
MAX_SPEND_PUBKEYS = 1_000_000 + 1
# ser_32(k) of BIP-352: four bytes, most significant first.
K_SIZE = 4


def recipient_keys(data: dict[str, Any]) -> tuple[bytes, bytes, dict[bytes, bytes]]:
    """Return the scan key, spend public key and label table of a receiving vector."""
    scan_key = bytes.fromhex(data["key_material"]["scan_priv_key"])
    spend_key = int.from_bytes(bytes.fromhex(data["key_material"]["spend_priv_key"]), "big")
    labels = dict(raw.create_label(scan_key, m) for m in data["labels"])
    return scan_key, bip352.public_key(spend_key), labels


@pytest.fixture
def simple() -> dict[str, Any]:
    """Return the arguments of create_candidate_outputs for "Simple send: two inputs"."""
    comment, data, expected = bip352.receiving_cases()[0]
    assert comment == "Simple send: two inputs"
    scan_key, spend_pubkey, _ = recipient_keys(data)
    return {
        "scan_key": scan_key,
        "tweak_data": bytes.fromhex(expected["tweak"]),
        "spend_pubkeys": [spend_pubkey],
    }


def test_tweak_data_of_every_receiving_vector() -> None:
    cases = bip352.receiving_cases()
    assert len(cases) == 32
    for comment, data, expected in cases:
        outpoints, input_pubkeys, _ = bip352.transaction(data)
        tweak_data = raw.create_tweak_data(outpoints, input_pubkeys)
        # The vectors have no tweak for a transaction that is not a silent payment.
        assert (None if tweak_data is None else tweak_data.hex()) == expected["tweak"], comment
    assert sum(expected["tweak"] is None for _, _, expected in cases) == 2


def test_candidates_agree_with_scanning() -> None:
    reference = bip352.load_reference()
    checked = 0
    labeled = 0
    for comment, data, _ in bip352.receiving_cases():
        outpoints, input_pubkeys, outputs = bip352.transaction(data)
        tweak_data = raw.create_tweak_data(outpoints, input_pubkeys)
        scan_key, spend_pubkey, labels = recipient_keys(data)
        spend_pubkeys = [spend_pubkey]
        spend_pubkeys += [raw.create_labeled_spend_pubkey(spend_pubkey, label) for label in labels]
        found = raw.scan_outputs(
            outpoints, input_pubkeys, outputs, scan_key, spend_pubkey, labels=labels
        )
        # A scan finds outputs in the order of k.
        for k, (output, tweak, label) in enumerate(found):
            assert tweak_data is not None, comment
            t_k, candidates = raw.create_candidate_outputs(scan_key, tweak_data, spend_pubkeys, k=k)
            assert len(candidates) == len(spend_pubkeys)
            position = 0 if label is None else 1 + list(labels).index(label)
            assert candidates[position] == output, (comment, k)
            expected_tweak = reference.Scalar.from_bytes_checked(t_k)
            if label is not None:
                expected_tweak += reference.Scalar.from_bytes_checked(labels[label])
                labeled += 1
            assert expected_tweak.to_bytes() == tweak, (comment, k)
            checked += 1
    # The K_max case alone finds 2323.
    assert checked > sp.K_MAX
    assert labeled > 0


secret_numbers = st.integers(min_value=1, max_value=bip352.group_order() - 1)


@settings(max_examples=20, deadline=None)
@given(
    scan=secret_numbers,
    input_keys=st.lists(secret_numbers, min_size=1, max_size=3),
    outpoints=st.lists(
        st.binary(min_size=OUTPOINT_SIZE, max_size=OUTPOINT_SIZE), min_size=3, max_size=4
    ),
    spend_keys=st.lists(secret_numbers, max_size=3),
    k=st.integers(min_value=0, max_value=sp.K_MAX - 1),
)
def test_results_agree_with_the_reference(
    scan: int, input_keys: list[int], outpoints: list[bytes], spend_keys: list[int], k: int
) -> None:
    reference = bip352.load_reference()
    input_pubkeys = [bip352.public_key(key) for key in input_keys]
    spend_pubkeys = [bip352.public_key(key) for key in spend_keys]
    tweak_data = raw.create_tweak_data(outpoints, input_pubkeys)

    # BIP-352, "Scanning", in the reference's arithmetic.
    input_sum = sum(input_keys) % bip352.group_order()
    if input_sum == 0:
        assert tweak_data is None
        return
    a_sum = input_sum * reference.G
    input_hash = reference.Scalar.from_bytes_checked(
        reference.tagged_hash("BIP0352/Inputs", min(outpoints) + a_sum.to_bytes_compressed())
    )
    tweak_point = input_hash * a_sum
    assert tweak_data is not None
    assert tweak_data == tweak_point.to_bytes_compressed()

    shared_secret = reference.Scalar(scan) * tweak_point
    t_k = reference.Scalar.from_bytes_checked(
        reference.tagged_hash(
            "BIP0352/SharedSecret",
            shared_secret.to_bytes_compressed() + k.to_bytes(K_SIZE, "big"),
        )
    )
    result = raw.create_candidate_outputs(bip352.secret_key(scan), tweak_data, spend_pubkeys, k=k)
    assert result == (
        t_k.to_bytes(),
        [(key * reference.G + t_k * reference.G).to_bytes_xonly() for key in spend_keys],
    )


def test_a_transaction_that_is_not_a_silent_payment_has_no_tweak_data() -> None:
    outpoints = [bytes(OUTPOINT_SIZE), bytes([1]) * OUTPOINT_SIZE]
    key = bip352.public_key(7)
    negated = bytes([key[0] ^ 1]) + key[1:]
    assert raw.create_tweak_data(outpoints, []) is None
    assert raw.create_tweak_data(outpoints, [key, negated]) is None
    # Only the sum counts: the two cancel, and the third is left.
    other = bip352.public_key(8)
    assert raw.create_tweak_data([*outpoints, outpoints[0]], [key, negated, other]) == (
        raw.create_tweak_data(outpoints, [other])
    )


def test_the_largest_transaction_has_tweak_data() -> None:
    key = bip352.public_key(1)
    outpoints = [bytes(OUTPOINT_SIZE)] * MAX_INPUTS
    tweak_data = raw.create_tweak_data(outpoints, [key] * MAX_INPUTS)
    assert tweak_data is not None
    assert len(tweak_data) == TWEAK_DATA_SIZE
    with pytest.raises(sp.InvalidArgumentError, match="outpoints must have at most 24390 items"):
        raw.create_tweak_data([*outpoints, outpoints[0]], [key])
    with pytest.raises(sp.InvalidArgumentError, match="input_pubkeys must have at most 24390"):
        raw.create_tweak_data(outpoints, [key] * (MAX_INPUTS + 1))


def test_create_tweak_data_refuses_bad_arguments() -> None:
    outpoint = bytes(OUTPOINT_SIZE)
    key = bip352.public_key(1)
    with pytest.raises(sp.InvalidArgumentError, match="outpoints must not be empty"):
        raw.create_tweak_data([], [])
    with pytest.raises(sp.InvalidArgumentError, match="more input public keys than outpoints"):
        raw.create_tweak_data([outpoint], [key, key])
    with pytest.raises(sp.InvalidArgumentError, match=r"outpoints\[0\] must be 36 bytes long"):
        raw.create_tweak_data([outpoint[1:]], [key])
    with pytest.raises(sp.InvalidArgumentError, match=r"input_pubkeys\[0\] must be 33 bytes"):
        raw.create_tweak_data([outpoint], [key[1:]])
    with pytest.raises(sp.InvalidTypeError):
        raw.create_tweak_data([outpoint], [key.hex()])  # type: ignore[list-item]
    with pytest.raises(sp.InvalidKeyError, match="not a compressed point"):
        raw.create_tweak_data([outpoint], [bytes([4]) + key[1:]])


def test_k_is_below_k_max(simple: dict[str, Any]) -> None:
    t_last, _ = raw.create_candidate_outputs(**simple, k=sp.K_MAX - 1)
    t_first, _ = raw.create_candidate_outputs(**simple)
    assert t_last != t_first
    with pytest.raises(sp.InvalidArgumentError, match="k must be below 2323"):
        raw.create_candidate_outputs(**simple, k=sp.K_MAX)
    for bad in (-1, UINT32_MAX + 1):
        with pytest.raises(sp.InvalidArgumentError):
            raw.create_candidate_outputs(**simple, k=bad)
    for wrong_type in (True, 1.0, "0"):
        with pytest.raises(sp.InvalidTypeError):
            raw.create_candidate_outputs(**simple, k=wrong_type)  # type: ignore[arg-type]


def test_create_candidate_outputs_refuses_bad_keys(simple: dict[str, Any]) -> None:
    order = bip352.secret_key(bip352.group_order())
    for bad_scan_key in (bytes(32), order):
        with pytest.raises(sp.InvalidKeyError, match="secret key is zero"):
            raw.create_candidate_outputs(**{**simple, "scan_key": bad_scan_key})
    not_a_point = bytes([4]) + simple["tweak_data"][1:]
    with pytest.raises(sp.InvalidKeyError, match="not a compressed point"):
        raw.create_candidate_outputs(**{**simple, "tweak_data": not_a_point})
    spend_pubkeys = [*simple["spend_pubkeys"], not_a_point]
    with pytest.raises(sp.InvalidKeyError, match="not a compressed point"):
        raw.create_candidate_outputs(**{**simple, "spend_pubkeys": spend_pubkeys})


def test_create_candidate_outputs_checks_sizes(simple: dict[str, Any]) -> None:
    assert raw.create_candidate_outputs(**{**simple, "spend_pubkeys": []})[1] == []
    for name in ("scan_key", "tweak_data"):
        with pytest.raises(sp.InvalidArgumentError, match=f"{name} must be"):
            raw.create_candidate_outputs(**{**simple, name: simple[name][1:]})
        with pytest.raises(sp.InvalidTypeError):
            raw.create_candidate_outputs(**{**simple, name: simple[name].hex()})
    short = [simple["spend_pubkeys"][0][1:]]
    with pytest.raises(sp.InvalidArgumentError, match=r"spend_pubkeys\[0\] must be 33 bytes"):
        raw.create_candidate_outputs(**{**simple, "spend_pubkeys": short})
    too_many = simple["spend_pubkeys"] * (MAX_SPEND_PUBKEYS + 1)
    with pytest.raises(sp.InvalidArgumentError, match="at most 1000001 items"):
        raw.create_candidate_outputs(**{**simple, "spend_pubkeys": too_many})


def test_the_limits_are_the_ones_of_the_compiled_module() -> None:
    assert _native.TWEAK_DATA_SIZE == TWEAK_DATA_SIZE
    assert _native.MAX_SPEND_PUBKEYS == MAX_SPEND_PUBKEYS


def test_the_compiled_module_checks_again(simple: dict[str, Any]) -> None:
    scan_key, tweak_data = simple["scan_key"], simple["tweak_data"]
    spend_pubkey = simple["spend_pubkeys"][0]
    outpoint, key = bytes(OUTPOINT_SIZE), bip352.public_key(1)
    for outpoint_arg, keys_arg in ((outpoint[1:], key), (outpoint, key[1:])):
        with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
            _native.create_tweak_data(outpoint_arg, keys_arg)
    with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
        _native.create_tweak_data(outpoint, key * (MAX_INPUTS + 1))
    bad_calls = [
        (scan_key[1:], tweak_data, spend_pubkey, 0),
        (scan_key, tweak_data[1:], spend_pubkey, 0),
        (scan_key, tweak_data, spend_pubkey[1:], 0),
        (scan_key, tweak_data, spend_pubkey * (MAX_SPEND_PUBKEYS + 1), 0),
    ]
    for arguments in bad_calls:
        with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
            _native.create_candidate_outputs(*arguments)
    with pytest.raises(sp.InvalidArgumentError, match="k must be below 2323"):
        _native.create_candidate_outputs(scan_key, tweak_data, spend_pubkey, sp.K_MAX)


def test_typed_candidates_agree_with_scanning() -> None:
    checked = 0
    for comment, data, _ in bip352.receiving_cases():
        receiver = bip352.typed_receiver(data)
        transaction = bip352.typed_transaction(data)
        found = {entry.output: entry for entry in receiver.scan(transaction)}
        tweak_data = transaction.tweak_data()
        if tweak_data is None:
            assert not found, comment
            continue
        # BIP-352, "Scanning": one output for each k, starting at 0.
        for k in range(len(found)):
            t_k, candidates = receiver.candidate_outputs(tweak_data, k=k)
            (match,) = [output for output in candidates if output in found]
            assert candidates[match] == found[match].label, comment
            if found[match].label is None:
                assert t_k == found[match].tweak, comment
            checked += 1
    assert checked == 2358


def test_typed_candidates_need_one_key_per_spend_public_key(
    simple: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    (spend_pubkey,) = simple["spend_pubkeys"]
    receiver = sp.Receiver(sp.Secret(simple["scan_key"]), spend_pubkey, "sp", (1,))
    tweak_data = simple["tweak_data"]
    # The address and its one label.
    assert len(receiver.candidate_outputs(tweak_data)[1]) == 1 + 1

    def one_candidate(*_: object, **__: object) -> tuple[bytes, list[bytes]]:
        return bip352.secret_key(1), [bytes(32)]

    monkeypatch.setattr(_receiver, "create_candidate_outputs", one_candidate)
    with pytest.raises(sp.InternalError, match="not one candidate output per spend public key"):
        receiver.candidate_outputs(tweak_data)
