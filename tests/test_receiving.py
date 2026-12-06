"""Scanning against the vectors, the reference and what a sender creates."""

from typing import Any

import bip352
import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

import pysilentpayments as sp
from pysilentpayments import _native, _receiver, raw

OUTPOINT_SIZE = 36
XONLY_PUBKEY_SIZE = 32
UINT32_MAX = 2**32 - 1
# The limits of tests/test_sending.py: what fits in a block.
MAX_INPUTS = 4_000_000 // (4 * 41)
MAX_TAPROOT_OUTPUTS = 4_000_000 // (4 * 43)
MAX_LABELS = 1_000_000
# The prime p of the field of secp256k1 (SEC 2, section 2.4.1).
FIELD_SIZE = 2**256 - 2**32 - 977
# SEC 1: the first byte of a compressed point with an even Y coordinate.
EVEN_Y_PREFIX = 0x02

K_MAX_CASE = (
    "Maximum per-group recipient limit K_max is exceeded (2324 matches): "
    "sending fails, receiver doesn't scan beyond limit"
)

Found = tuple[bytes, bytes, bytes | None]


def taproot_pubkey(secret: int) -> bytes:
    """Return the key extract_input_pubkey gives for a taproot output with this secret key."""
    return bytes([EVEN_Y_PREFIX]) + bip352.public_key(secret)[1:]


def spend_secret(spend_key: bytes, tweak: bytes) -> Any:  # noqa: ANN401
    """Return the secret key of an output found with `tweak`, as a scalar of the reference."""
    reference = bip352.load_reference()
    return reference.Scalar.from_bytes_checked(spend_key) + reference.Scalar.from_bytes_checked(
        tweak
    )


def reference_scan(
    outpoints: list[bytes],
    input_pubkeys: list[bytes],
    outputs: list[bytes],
    keys: tuple[bytes, bytes],
    labels: dict[bytes, bytes],
) -> set[tuple[str, str]]:
    """Run the reference's scanning and return its `(pub_key, priv_key_tweak)` pairs."""
    reference = bip352.load_reference()
    scan_key, spend_pubkey = keys
    reference_outpoints = []
    for serialized in outpoints:
        reference_outpoint = reference.COutPoint()
        reference_outpoint.hash = serialized[:XONLY_PUBKEY_SIZE]
        reference_outpoint.n = int.from_bytes(serialized[XONLY_PUBKEY_SIZE:], "little")
        assert reference_outpoint.serialize() == serialized
        reference_outpoints.append(reference_outpoint)
    pubkey_sum = reference.GE.sum(
        *(reference.GE.from_bytes_compressed(pubkey) for pubkey in input_pubkeys)
    )
    wallet = reference.scanning(
        b_scan=reference.Scalar.from_bytes_checked(scan_key),
        B_spend=reference.GE.from_bytes_compressed(spend_pubkey),
        A_sum=pubkey_sum,
        input_hash=reference.get_input_hash(reference_outpoints, pubkey_sum),
        outputs_to_check=list(outputs),
        labels={label.hex(): tweak.hex() for label, tweak in labels.items()},
    )
    return {(entry["pub_key"], entry["priv_key_tweak"]) for entry in wallet}


@pytest.fixture(scope="module")
def simple() -> dict[str, Any]:
    """Return the arguments of scan_outputs for the first vector, and its spend key."""
    comment, data, _ = bip352.receiving_cases()[0]
    assert comment == "Simple send: two inputs"
    outpoints, input_pubkeys, outputs = bip352.transaction(data)
    spend_key = bytes.fromhex(data["key_material"]["spend_priv_key"])
    return {
        "outpoints": outpoints,
        "input_pubkeys": input_pubkeys,
        "outputs": outputs,
        "scan_key": bytes.fromhex(data["key_material"]["scan_priv_key"]),
        "spend_pubkey": bip352.public_key(int.from_bytes(spend_key, "big")),
    }


def test_every_receiving_vector() -> None:
    reference = bip352.load_reference()
    # The message and the auxiliary data the vectors were signed with.
    message = reference.hash_sha256(b"message")
    auxiliary = reference.hash_sha256(b"random auxiliary data")
    cases = bip352.receiving_cases()
    assert len(cases) == 32
    counted_only = 0
    for comment, data, expected in cases:
        outpoints, input_pubkeys, outputs = bip352.transaction(data)
        scan_key = bytes.fromhex(data["key_material"]["scan_priv_key"])
        spend_key = bytes.fromhex(data["key_material"]["spend_priv_key"])
        labels = dict(raw.create_label(scan_key, m) for m in data["labels"])
        found = raw.scan_outputs(
            outpoints,
            input_pubkeys,
            outputs,
            scan_key,
            bip352.public_key(int.from_bytes(spend_key, "big")),
            labels=labels,
        )
        if "outputs" not in expected:
            assert len(found) == expected["n_outputs"], comment
            counted_only += 1
            continue
        entries = set()
        for output, tweak, _ in found:
            # BIP-340 signs with the key whose point has an even Y.
            secret = spend_secret(spend_key, tweak)
            if not (secret * reference.G).has_even_y():
                secret = -secret
            signature = reference.schnorr_sign(message, secret.to_bytes(), auxiliary)
            entries.add((output.hex(), tweak.hex(), signature.hex()))
        assert entries == {
            (entry["pub_key"], entry["priv_key_tweak"], entry["signature"])
            for entry in expected["outputs"]
        }, comment
    assert counted_only == 1


def test_scanning_stops_at_k_max() -> None:
    (data,) = [data for comment, data, _ in bip352.receiving_cases() if comment == K_MAX_CASE]
    outpoints, input_pubkeys, outputs = bip352.transaction(data)
    assert len(set(outputs)) == sp.K_MAX + 1
    scan_key = bytes.fromhex(data["key_material"]["scan_priv_key"])
    spend_key = int.from_bytes(bytes.fromhex(data["key_material"]["spend_priv_key"]), "big")
    # Every output of this vector pays the address with this label.
    (m,) = data["labels"]
    label, tweak = raw.create_label(scan_key, m)
    found = raw.scan_outputs(
        outpoints,
        input_pubkeys,
        outputs,
        scan_key,
        bip352.public_key(spend_key),
        labels={label: tweak},
    )
    assert len(found) == sp.K_MAX
    assert {output for output, _, _ in found} < set(outputs)
    assert {found_label for _, _, found_label in found} == {label}
    assert len({found_tweak for _, found_tweak, _ in found}) == sp.K_MAX


def test_a_found_output_names_its_label() -> None:
    labeled = 0
    for _, data, expected in bip352.receiving_cases():
        if "outputs" not in expected:
            continue
        outpoints, input_pubkeys, outputs = bip352.transaction(data)
        scan_key = bytes.fromhex(data["key_material"]["scan_priv_key"])
        spend_key = bytes.fromhex(data["key_material"]["spend_priv_key"])
        spend_pubkey = bip352.public_key(int.from_bytes(spend_key, "big"))
        labels = dict(raw.create_label(scan_key, m) for m in data["labels"])
        for output, tweak, label in raw.scan_outputs(
            outpoints, input_pubkeys, outputs, scan_key, spend_pubkey, labels=labels
        ):
            # P = (b_spend + tweak) * G, whatever the label.
            point = spend_secret(spend_key, tweak) * bip352.load_reference().G
            assert point.to_bytes_xonly() == output
            assert label is None or label in labels
            labeled += label is not None
        # Without the labels only the outputs to the plain address are found.
        plain = raw.scan_outputs(outpoints, input_pubkeys, outputs, scan_key, spend_pubkey)
        assert all(label is None for _, _, label in plain)
        assert plain == raw.scan_outputs(
            outpoints, input_pubkeys, outputs, scan_key, spend_pubkey, labels={}
        )
    assert labeled > 0


secret_numbers = st.integers(min_value=1, max_value=bip352.group_order() - 1)


@settings(max_examples=15, deadline=None)
@given(
    scan=secret_numbers,
    spend=secret_numbers,
    inputs=st.lists(
        st.tuples(
            secret_numbers,
            st.booleans(),
            st.binary(min_size=OUTPOINT_SIZE, max_size=OUTPOINT_SIZE),
        ),
        min_size=1,
        max_size=3,
    ),
    label_numbers=st.lists(st.integers(min_value=0, max_value=UINT32_MAX), unique=True, max_size=3),
    # Which address each output pays: -1 is somebody else, 0 the plain
    # address, and i the address with the i-th label, if there is one.
    payments=st.lists(st.integers(min_value=-1, max_value=3), min_size=1, max_size=5),
)
# 6 * G has an odd Y, so the taproot key counts negated and the two cancel.
@example(
    scan=1,
    spend=2,
    inputs=[(6, False, bytes(OUTPOINT_SIZE)), (6, True, bytes([1]) * OUTPOINT_SIZE)],
    label_numbers=[sp.CHANGE_LABEL_M],
    payments=[0, 1],
)
def test_the_receiver_finds_what_the_sender_creates(
    scan: int,
    spend: int,
    inputs: list[tuple[int, bool, bytes]],
    label_numbers: list[int],
    payments: list[int],
) -> None:
    scan_key, spend_key = bip352.secret_key(scan), bip352.secret_key(spend)
    scan_pubkey, spend_pubkey = bip352.public_key(scan), bip352.public_key(spend)
    labels = dict(raw.create_label(scan_key, m) for m in label_numbers)
    # The label of each address of the recipient; the plain address has none.
    address_labels: list[bytes | None] = [None, *labels]
    paid_labels = [address_labels[payment % len(address_labels)] for payment in payments]
    # Somebody else: another scan key, never equal to `scan`.
    foreign_scan = scan % (bip352.group_order() - 1) + 1
    foreign = (bip352.public_key(foreign_scan), spend_pubkey)
    recipients = [
        foreign
        if payment < 0
        else (
            scan_pubkey,
            spend_pubkey if label is None else raw.create_labeled_spend_pubkey(spend_pubkey, label),
        )
        for payment, label in zip(payments, paid_labels, strict=True)
    ]
    outpoints = [input_outpoint for _, _, input_outpoint in inputs]
    input_pubkeys = [
        taproot_pubkey(key) if taproot else bip352.public_key(key) for key, taproot, _ in inputs
    ]
    taproot_keys = [bip352.secret_key(key) for key, taproot, _ in inputs if taproot]
    plain_keys = [bip352.secret_key(key) for key, taproot, _ in inputs if not taproot]

    try:
        outputs = raw.create_outputs(outpoints, taproot_keys, plain_keys, recipients)
    except sp.OutputCreationError:
        # The keys sum to zero: nobody can pay with these inputs, and a
        # recipient finds nothing whatever the outputs are.
        outputs = [bip352.public_key(key)[1:] for key in range(1, 4)]
        assert (
            raw.scan_outputs(
                outpoints, input_pubkeys, outputs, scan_key, spend_pubkey, labels=labels
            )
            == []
        )
        return

    found = raw.scan_outputs(
        outpoints, input_pubkeys, outputs, scan_key, spend_pubkey, labels=labels
    )
    expected = {
        output: label
        for output, payment, label in zip(outputs, payments, paid_labels, strict=True)
        if payment >= 0
    }
    assert {output: label for output, _, label in found} == expected
    assert len(found) == len(expected)
    for output, tweak, _ in found:
        point = spend_secret(spend_key, tweak) * bip352.load_reference().G
        assert point.to_bytes_xonly() == output
    assert {(output.hex(), tweak.hex()) for output, tweak, _ in found} == reference_scan(
        outpoints, input_pubkeys, outputs, (scan_key, spend_pubkey), labels
    )
    # The other recipient finds the rest, and nothing of ours.
    theirs = raw.scan_outputs(
        outpoints, input_pubkeys, outputs, bip352.secret_key(foreign_scan), spend_pubkey
    )
    assert {output for output, _, _ in theirs} == set(outputs) - set(expected)


def test_outputs_are_found_in_any_order(simple: dict[str, Any]) -> None:
    (expected,) = raw.scan_outputs(**simple)
    others = [bip352.public_key(key)[1:] for key in range(1, 12)]
    for position in (0, 5, len(others)):
        outputs = [*others[:position], *simple["outputs"], *others[position:]]
        assert raw.scan_outputs(**{**simple, "outputs": outputs}) == [expected]
        assert raw.scan_outputs(**{**simple, "outputs": tuple(outputs)}) == [expected]
    # The same key in two outputs is reported once: both are spent with the
    # same tweak.
    assert raw.scan_outputs(**{**simple, "outputs": simple["outputs"] * 2}) == [expected]
    assert raw.scan_outputs(**{**simple, "outputs": others}) == []


def test_outputs_that_are_not_points_are_skipped(simple: dict[str, Any]) -> None:
    (expected,) = raw.scan_outputs(**simple)
    reference = bip352.load_reference()
    # x = 5 has no point on the curve, and the last two are not below the
    # field size.
    not_points = [
        (5).to_bytes(XONLY_PUBKEY_SIZE, "big"),
        FIELD_SIZE.to_bytes(XONLY_PUBKEY_SIZE, "big"),
        bytes([0xFF]) * XONLY_PUBKEY_SIZE,
    ]
    for not_a_point in not_points:
        with pytest.raises(ValueError, match=r".*"):
            reference.GE.from_bytes_xonly(not_a_point)
    outputs = [not_points[0], *simple["outputs"], *not_points[1:]]
    assert raw.scan_outputs(**{**simple, "outputs": outputs}) == [expected]
    assert raw.scan_outputs(**{**simple, "outputs": not_points}) == []


def test_a_transaction_that_is_not_a_silent_payment_has_no_outputs(
    simple: dict[str, Any],
) -> None:
    assert len(raw.scan_outputs(**simple)) == 1
    assert raw.scan_outputs(**{**simple, "input_pubkeys": []}) == []
    assert raw.scan_outputs(**{**simple, "outputs": []}) == []
    # A key and its negation: the sum is the point at infinity.
    key = bip352.public_key(7)
    negated = bytes([key[0] ^ 1]) + key[1:]
    assert raw.scan_outputs(**{**simple, "input_pubkeys": [key, negated]}) == []
    # The smallest outpoint is part of the shared secret.
    smaller = bytes(OUTPOINT_SIZE)
    assert raw.scan_outputs(**{**simple, "outpoints": [*simple["outpoints"], smaller]}) == []
    larger = bytes([0xFF]) * OUTPOINT_SIZE
    assert len(raw.scan_outputs(**{**simple, "outpoints": [larger, *simple["outpoints"]]})) == 1


def test_the_largest_transaction_is_scanned(simple: dict[str, Any]) -> None:
    input_pubkeys = [simple["input_pubkeys"][0]] * MAX_INPUTS
    outpoints = [simple["outpoints"][0]] * MAX_INPUTS
    outputs = [bip352.public_key(3)[1:]] * MAX_TAPROOT_OUTPUTS
    arguments = {**simple, "outpoints": outpoints, "input_pubkeys": input_pubkeys}
    assert raw.scan_outputs(**{**arguments, "outputs": outputs}) == []
    with pytest.raises(sp.InvalidArgumentError, match="outputs must have at most 23255 items"):
        raw.scan_outputs(**{**arguments, "outputs": [*outputs, outputs[0]]})
    with pytest.raises(sp.InvalidArgumentError, match="input_pubkeys must have at most 24390"):
        raw.scan_outputs(
            **{
                **simple,
                "outpoints": [*outpoints, outpoints[0]][:MAX_INPUTS],
                "input_pubkeys": [*input_pubkeys, input_pubkeys[0]],
            }
        )


def test_the_limits_are_the_ones_of_the_compiled_module() -> None:
    assert _native.MAX_TAPROOT_OUTPUTS == MAX_TAPROOT_OUTPUTS
    assert _native.MAX_RECIPIENTS == MAX_TAPROOT_OUTPUTS
    assert _native.MAX_LABELS == MAX_LABELS


def test_keys_out_of_range_are_refused(simple: dict[str, Any]) -> None:
    order = bip352.group_order()
    for out_of_range in (0, order, order + 1, 2**256 - 1):
        bad_key = bip352.secret_key(out_of_range)
        with pytest.raises(sp.InvalidKeyError, match="secret key is zero or not below") as raised:
            raw.scan_outputs(**{**simple, "scan_key": bad_key})
        assert bad_key.hex() not in str(raised.value)
    not_a_point = bytes([EVEN_Y_PREFIX]) + bytes(_native.PUBLIC_KEY_SIZE - 1)
    with pytest.raises(sp.InvalidKeyError, match="public key is not a compressed point"):
        raw.scan_outputs(**{**simple, "spend_pubkey": not_a_point})
    with pytest.raises(sp.InvalidKeyError, match="public key is not a compressed point"):
        raw.scan_outputs(**{**simple, "input_pubkeys": [simple["input_pubkeys"][0], not_a_point]})


def test_label_tweaks_out_of_range_are_refused(simple: dict[str, Any]) -> None:
    label, tweak = raw.create_label(simple["scan_key"], 1)
    other_label, _ = raw.create_label(simple["scan_key"], 2)
    assert len(raw.scan_outputs(**simple, labels={label: tweak})) == 1
    order = bip352.group_order()
    for out_of_range in (0, order, order + 1, 2**256 - 1):
        bad_tweak = bip352.secret_key(out_of_range)
        for labels in ({label: bad_tweak}, {label: tweak, other_label: bad_tweak}):
            with pytest.raises(sp.InvalidLabelError, match="label tweak is zero or not") as raised:
                raw.scan_outputs(**simple, labels=labels)
            assert bad_tweak.hex() not in str(raised.value)
            assert tweak.hex() not in str(raised.value)


def test_scan_outputs_refuses_bad_transaction_data(simple: dict[str, Any]) -> None:
    def scan(**changed: object) -> list[Found]:
        return raw.scan_outputs(**{**simple, **changed})

    for name, size in (("outpoints", 36), ("input_pubkeys", 33), ("outputs", 32)):
        good = simple[name]
        for not_a_list in (good[0], None, iter(good)):
            with pytest.raises(sp.InvalidTypeError, match=f"{name} must be a list or tuple"):
                scan(**{name: not_a_list})
        with pytest.raises(sp.InvalidTypeError, match=rf"{name}\[0\] must be bytes"):
            scan(**{name: [good[0].hex()]})
        for wrong_size in (size - 1, size + 1):
            with pytest.raises(sp.InvalidArgumentError, match=rf"{name}\[0\] must be {size} bytes"):
                scan(**{name: [bytes(wrong_size)]})
    with pytest.raises(sp.InvalidArgumentError, match="outpoints must not be empty"):
        scan(outpoints=[])
    with pytest.raises(sp.InvalidArgumentError, match="more input public keys than outpoints"):
        scan(outpoints=simple["outpoints"][:1])


def test_scan_outputs_refuses_bad_keys_and_labels(simple: dict[str, Any]) -> None:
    def scan(**changed: object) -> list[Found]:
        return raw.scan_outputs(**{**simple, **changed})

    label, tweak = raw.create_label(simple["scan_key"], 1)
    with pytest.raises(sp.InvalidTypeError, match="scan_key must be bytes"):
        scan(scan_key=simple["scan_key"].hex())
    with pytest.raises(sp.InvalidArgumentError, match="scan_key must be 32 bytes"):
        scan(scan_key=simple["scan_key"][1:])
    with pytest.raises(sp.InvalidTypeError, match="spend_pubkey must be bytes"):
        scan(spend_pubkey=None)
    with pytest.raises(sp.InvalidArgumentError, match="spend_pubkey must be 33 bytes"):
        scan(spend_pubkey=simple["spend_pubkey"][1:])
    for not_a_dict in ([(label, tweak)], label, 1):
        with pytest.raises(sp.InvalidTypeError, match="labels must be a dict or None"):
            scan(labels=not_a_dict)
    with pytest.raises(sp.InvalidTypeError, match="a key of labels must be bytes"):
        scan(labels={1: tweak})
    with pytest.raises(sp.InvalidArgumentError, match="a key of labels must be 33 bytes"):
        scan(labels={label[1:]: tweak})
    with pytest.raises(sp.InvalidTypeError, match="a value of labels must be bytes") as raised:
        scan(labels={label: tweak.hex()})
    assert tweak.hex() not in str(raised.value)
    with pytest.raises(sp.InvalidArgumentError, match="a value of labels must be 32 bytes"):
        scan(labels={label: tweak[1:]})
    too_many = dict.fromkeys(range(MAX_LABELS + 1), tweak)
    with pytest.raises(sp.InvalidArgumentError, match="labels must have at most 1000000 items"):
        scan(labels=too_many)


def test_the_compiled_module_checks_again(simple: dict[str, Any]) -> None:
    smallest = min(simple["outpoints"])
    pubkeys = b"".join(simple["input_pubkeys"])
    outputs = b"".join(simple["outputs"])
    scan_key, spend_pubkey = simple["scan_key"], simple["spend_pubkey"]
    (first, first_tweak), (second, second_tweak) = sorted(
        raw.create_label(scan_key, m) for m in (1, 2)
    )
    good = (smallest, pubkeys, outputs, scan_key, spend_pubkey, first + second)
    tweaks = (first_tweak, second_tweak)
    assert _native.scan_outputs(*good, tweaks) == raw.scan_outputs(**simple)

    bad_calls: list[tuple[Any, ...]] = [
        (smallest[1:], *good[1:], tweaks),
        (smallest, pubkeys[1:], *good[2:], tweaks),
        (smallest, pubkeys, outputs[1:], *good[3:], tweaks),
        (*good[:3], scan_key[1:], spend_pubkey, first + second, tweaks),
        (*good[:4], spend_pubkey[1:], first + second, tweaks),
        (*good[:5], first + second[1:], tweaks),
        (*good[:5], first, tweaks),
        (*good, (first_tweak, second_tweak[1:])),
        (smallest, pubkeys * (MAX_INPUTS + 1), *good[2:], tweaks),
        (smallest, pubkeys, outputs * (MAX_TAPROOT_OUTPUTS + 1), *good[3:], tweaks),
        (*good[:5], first * (MAX_LABELS + 1), ()),
    ]
    for arguments in bad_calls:
        with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
            _native.scan_outputs(*arguments)
    with pytest.raises(TypeError, match="secret keys and tweaks must be bytes"):
        _native.scan_outputs(*good, (first_tweak, second_tweak.hex()))  # type: ignore[arg-type]
    # The package sorts the labels; the compiled module only checks the order.
    for unordered in (second + first, first + first):
        with pytest.raises(sp.InternalError, match="internal error"):
            _native.scan_outputs(*good[:5], unordered, tweaks)


def test_every_receiving_vector_through_the_typed_api() -> None:
    for comment, data, expected in bip352.receiving_cases():
        receiver = bip352.typed_receiver(data)
        addresses = [receiver.address()] + [receiver.address(m) for m in data["labels"]]
        assert [str(address) for address in addresses] == expected["addresses"], comment
        found = receiver.scan(bip352.typed_transaction(data))
        # The same outputs, tweaks and labels as the bytes-level scan.
        scan_key = bytes(receiver.scan_key)
        tweaks = dict(raw.create_label(scan_key, m) for m in data["labels"])
        numbers = {raw.create_label(scan_key, m)[0]: m for m in data["labels"]}
        outpoints, input_pubkeys, outputs = bip352.transaction(data)
        keys = (scan_key, receiver.spend_pubkey)
        expected_found = [
            (output, tweak, None if label is None else numbers[label])
            for output, tweak, label in raw.scan_outputs(
                outpoints, input_pubkeys, outputs, *keys, labels=tweaks
            )
        ]
        assert [(entry.output, bytes(entry.tweak), entry.label) for entry in found] == (
            expected_found
        ), comment
        if "outputs" not in expected:
            assert len(found) == expected["n_outputs"], comment
            continue
        assert {(entry.output.hex(), bytes(entry.tweak).hex()) for entry in found} == {
            (entry["pub_key"], entry["priv_key_tweak"]) for entry in expected["outputs"]
        }, comment


@pytest.fixture(scope="module")
def typed_simple() -> tuple[sp.Receiver, sp.Transaction]:
    _, data, _ = bip352.receiving_cases()[0]
    return bip352.typed_receiver(data), bip352.typed_transaction(data)


def test_a_receiver_skips_a_transaction_that_spends_future_segwit(
    typed_simple: tuple[sp.Receiver, sp.Transaction],
) -> None:
    receiver, transaction = typed_simple
    assert len(receiver.scan(transaction)) == 1
    version_2 = bytes.fromhex("5220") + bytes(32)
    future = sp.TxInput(sp.Outpoint("ab" * 32, 0), version_2, witness=(bytes(64),))
    assert receiver.scan(sp.Transaction((*transaction.inputs, future), transaction.outputs)) == []


def test_a_receiver_keeps_its_labels_sorted_once() -> None:
    scan_key, spend_pubkey = bip352.secret_key(1), bip352.public_key(2)
    receiver = sp.Receiver(sp.Secret(scan_key), spend_pubkey, "tsp", labels=[5, 0, 5])  # type: ignore[arg-type]
    assert receiver.labels == (0, 5)
    assert receiver.scan_pubkey == bip352.public_key(1)
    assert str(receiver.address()) == raw.encode_address(bip352.public_key(1), spend_pubkey, "tsp")
    labeled = raw.create_labeled_spend_pubkey(spend_pubkey, raw.create_label(scan_key, 5)[0])
    assert receiver.address(5) == sp.SilentPaymentAddress(bip352.public_key(1), labeled, "tsp")


def test_a_receiver_refuses_bad_arguments() -> None:
    scan_key, spend_pubkey = sp.Secret(bip352.secret_key(1)), bip352.public_key(2)
    with pytest.raises(sp.InvalidTypeError, match="scan_key must be Secret"):
        sp.Receiver(bip352.secret_key(1), spend_pubkey, "sp")  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidKeyError, match="zero or not below the group order"):
        sp.Receiver(sp.Secret(bytes(32)), spend_pubkey, "sp")
    with pytest.raises(sp.InvalidKeyError, match="not a compressed point"):
        sp.Receiver(scan_key, b"\x02" + bytes(32), "sp")
    with pytest.raises(sp.InvalidAddressError, match="hrp must be 'sp' or 'tsp'"):
        sp.Receiver(scan_key, spend_pubkey, "bc")
    with pytest.raises(sp.InvalidTypeError, match="labels must be a list or tuple"):
        sp.Receiver(scan_key, spend_pubkey, "sp", labels={1})  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match=f"labels must have at most {MAX_LABELS}"):
        sp.Receiver(scan_key, spend_pubkey, "sp", labels=(0,) * (MAX_LABELS + 1))
    with pytest.raises(sp.InvalidArgumentError, match=r"labels\[1\] must be between"):
        sp.Receiver(scan_key, spend_pubkey, "sp", labels=(0, -1))
    with pytest.raises(sp.InvalidTypeError, match=r"labels\[0\] must be int"):
        sp.Receiver(scan_key, spend_pubkey, "sp", labels=("1",))  # type: ignore[arg-type]


def test_an_address_needs_a_label_of_the_receiver() -> None:
    receiver = sp.Receiver(sp.Secret(bip352.secret_key(1)), bip352.public_key(2), "sp", (1,))
    with pytest.raises(sp.InvalidLabelError, match="not one of the labels of this receiver"):
        receiver.address(2)
    with pytest.raises(sp.InvalidTypeError, match="label must be int"):
        receiver.address("1")  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match="label must be between"):
        receiver.address(-1)


def test_scan_takes_a_transaction(typed_simple: tuple[sp.Receiver, sp.Transaction]) -> None:
    receiver, transaction = typed_simple
    with pytest.raises(sp.InvalidTypeError, match="transaction must be Transaction"):
        receiver.scan(transaction.inputs)  # type: ignore[arg-type]


def test_a_label_the_scan_was_not_given_is_an_internal_error(
    typed_simple: tuple[sp.Receiver, sp.Transaction], monkeypatch: pytest.MonkeyPatch
) -> None:
    receiver, transaction = typed_simple

    def scan_with_an_unknown_label(*_: object, **__: object) -> list[Found]:
        return [(bytes(XONLY_PUBKEY_SIZE), bip352.secret_key(1), bip352.public_key(1))]

    monkeypatch.setattr(_receiver, "scan_outputs", scan_with_an_unknown_label)
    with pytest.raises(sp.InternalError, match="label that was not given"):
        receiver.scan(transaction)


def test_found_outputs_check_their_fields() -> None:
    output, tweak = bip352.public_key(4)[1:], sp.Secret(bip352.secret_key(3))
    assert sp.FoundOutput(output, tweak, UINT32_MAX).label == UINT32_MAX
    with pytest.raises(sp.InvalidArgumentError, match="output must be 32 bytes long"):
        sp.FoundOutput(output + b"\x00", tweak, None)
    with pytest.raises(sp.InvalidTypeError, match="tweak must be Secret"):
        sp.FoundOutput(output, bip352.secret_key(3), None)  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match="label must be between"):
        sp.FoundOutput(output, tweak, UINT32_MAX + 1)
