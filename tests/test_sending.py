"""Creating outputs against the vectors, the reference and the BIP's limits."""

from typing import Any

import bip352
import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

import pysilentpayments as sp
from pysilentpayments import _native

OUTPOINT_SIZE = 36
# SEC 1: the first byte of a compressed point with an odd Y coordinate.
ODD_Y_PREFIX = 0x03
XONLY_PUBKEY_SIZE = 32
# A block weighs at most 4,000,000 units and a byte outside the witness weighs
# four. The smallest input has 41 bytes and a taproot output has 43.
MAX_INPUTS = 4_000_000 // (4 * 41)
MAX_RECIPIENTS = 4_000_000 // (4 * 43)

K_MAX_CASE = (
    "Maximum per-group recipient limit K_max is exceeded (2324 matches): "
    "sending fails, receiver doesn't scan beyond limit"
)
# The vector cases in which the sender must not create outputs, by their
# comment, and the error each one raises.
FAILING_CASES: dict[str, type[sp.SilentPaymentsError]] = {
    "No valid inputs, sender generates no outputs": sp.NoEligibleInputsError,
    "Input keys sum up to zero / point at infinity: sending fails, receiver skips tx": (
        sp.OutputCreationError
    ),
    K_MAX_CASE: sp.RecipientLimitError,
}

Recipient = tuple[bytes, bytes]
Arguments = tuple[list[bytes], list[bytes], list[bytes], list[Recipient]]


def outpoint(txid: str, vout: int) -> bytes:
    reference = bip352.load_reference()
    serialized: bytes = reference.COutPoint(hash=reference.deser_txid(txid), n=vout).serialize()
    return serialized


def secret_key(value: int) -> bytes:
    return value.to_bytes(_native.SECRET_KEY_SIZE, "big")


def public_key(value: int) -> bytes:
    compressed: bytes = (value * bip352.load_reference().G).to_bytes_compressed()
    return compressed


def group_order() -> int:
    order: int = bip352.load_reference().GE.ORDER
    return order


def sending_arguments(sending: dict[str, Any]) -> Arguments:
    """Turn the `given` of a sending vector into the arguments of create_outputs."""
    reference = bip352.load_reference()
    outpoints: list[bytes] = []
    taproot_keys: list[bytes] = []
    plain_keys: list[bytes] = []
    for vin in sending["vin"]:
        outpoints.append(outpoint(vin["txid"], vin["vout"]))
        witness = reference.CTxInWitness().deserialize(reference.from_hex(vin["txinwitness"]))
        script_pubkey = bytes.fromhex(vin["prevout"]["scriptPubKey"]["hex"])
        pubkey = sp.extract_input_pubkey(
            bytes.fromhex(vin["scriptSig"]), witness.scriptWitness.stack, script_pubkey
        )
        if pubkey is None:
            continue
        keys = taproot_keys if reference.is_p2tr(script_pubkey) else plain_keys
        keys.append(bytes.fromhex(vin["private_key"]))
    recipients: list[Recipient] = []
    for entry in sending["recipients"]:
        recipient = (bytes.fromhex(entry["scan_pub_key"]), bytes.fromhex(entry["spend_pub_key"]))
        recipients.extend([recipient] * entry.get("count", 1))
    return outpoints, taproot_keys, plain_keys, recipients


def vector_case(comment: str) -> dict[str, Any]:
    (case,) = [case for case in bip352.load_vectors() if case["comment"] == comment]
    return case


@pytest.fixture(scope="module")
def simple_send() -> Arguments:
    return sending_arguments(vector_case("Simple send: two inputs")["sending"][0]["given"])


@pytest.fixture(scope="module")
def k_max_send() -> Arguments:
    case = vector_case(K_MAX_CASE)
    return sending_arguments(case["sending"][0]["given"])


def test_every_sending_vector() -> None:
    succeeded = 0
    failed: list[str] = []
    for case in bip352.load_vectors():
        (sending,) = case["sending"]
        arguments = sending_arguments(sending["given"])
        expected_sets = sending["expected"]["outputs"]
        error = FAILING_CASES.get(case["comment"])
        if error is not None:
            assert expected_sets == [[]]
            with pytest.raises(error):
                sp.create_outputs(*arguments)
            failed.append(case["comment"])
            continue
        outputs = [output.hex() for output in sp.create_outputs(*arguments)]
        assert len(outputs) == len(arguments[3])
        assert any(set(outputs) == set(expected) for expected in expected_sets), case["comment"]
        succeeded += 1
    assert len(failed) == len(FAILING_CASES)
    assert succeeded + len(failed) == 31


def test_the_group_limit_is_k_max(k_max_send: Arguments) -> None:
    outpoints, taproot_keys, plain_keys, recipients = k_max_send
    assert len(recipients) == sp.K_MAX + 1
    assert len(set(recipients)) == 1

    # The receiving side of this vector lists the outputs for k = 0 to K_max.
    case = vector_case(K_MAX_CASE)
    all_outputs = set(case["receiving"][0]["given"]["outputs"])
    assert len(all_outputs) == sp.K_MAX + 1

    outputs = sp.create_outputs(outpoints, taproot_keys, plain_keys, recipients[: sp.K_MAX])
    assert len(set(outputs)) == sp.K_MAX
    assert {output.hex() for output in outputs} < all_outputs

    with pytest.raises(sp.RecipientLimitError, match="more than 2323 recipients share a scan"):
        sp.create_outputs(outpoints, taproot_keys, plain_keys, recipients)


def test_the_group_limit_counts_recipients_with_the_same_scan_key(k_max_send: Arguments) -> None:
    outpoints, taproot_keys, plain_keys, recipients = k_max_send
    scan_pubkey, spend_pubkey = recipients[0]
    other_spend: Recipient = (scan_pubkey, public_key(5))
    other_scan: Recipient = (public_key(6), spend_pubkey)
    half = (sp.K_MAX + 1) // 2

    # Another spend key, as a labeled address has, is the same group.
    scattered = [other_scan, *recipients[:half], other_scan, *([other_spend] * half), other_scan]
    assert len(scattered) == sp.K_MAX + 4
    with pytest.raises(sp.RecipientLimitError):
        sp.create_outputs(outpoints, taproot_keys, plain_keys, scattered)

    # One recipient fewer in that group, and one more in the other.
    scattered[1] = other_scan
    outputs = sp.create_outputs(outpoints, taproot_keys, plain_keys, scattered)
    assert len(set(outputs)) == len(scattered)
    alone = sp.create_outputs(outpoints, taproot_keys, plain_keys, [other_scan] * 4)
    assert [outputs[0], outputs[1], outputs[half + 1], outputs[-1]] == alone


def test_outputs_come_in_the_order_of_the_recipients(simple_send: Arguments) -> None:
    outpoints, taproot_keys, plain_keys, (first,) = simple_send
    second: Recipient = (public_key(5), public_key(6))
    mixed = sp.create_outputs(outpoints, taproot_keys, plain_keys, [first, second, first])
    first_group = sp.create_outputs(outpoints, taproot_keys, plain_keys, [first, first])
    (second_group,) = sp.create_outputs(outpoints, taproot_keys, plain_keys, [second])
    assert mixed == [first_group[0], second_group, first_group[1]]
    assert sp.create_outputs(outpoints, taproot_keys, plain_keys, (second, first, first)) == [
        second_group,
        *first_group,
    ]


def test_the_order_of_the_outpoints_does_not_matter(simple_send: Arguments) -> None:
    outpoints, taproot_keys, plain_keys, recipients = simple_send
    expected = sp.create_outputs(outpoints, taproot_keys, plain_keys, recipients)
    assert sp.create_outputs(outpoints[::-1], taproot_keys, plain_keys, recipients) == expected
    assert sp.create_outputs(tuple(outpoints), taproot_keys, plain_keys, recipients) == expected
    # An input without a key counts if its outpoint is the smallest.
    smaller = bytes(OUTPOINT_SIZE)
    assert smaller < min(outpoints)
    assert (
        sp.create_outputs([*outpoints, smaller], taproot_keys, plain_keys, recipients) != expected
    )
    larger = bytes([0xFF]) * OUTPOINT_SIZE
    assert sp.create_outputs([larger, *outpoints], taproot_keys, plain_keys, recipients) == expected


secret_keys = st.integers(min_value=1, max_value=group_order() - 1).map(secret_key)
outpoints_strategy = st.lists(st.binary(min_size=OUTPOINT_SIZE, max_size=OUTPOINT_SIZE), max_size=2)


@settings(max_examples=20, deadline=None)
@given(
    inputs=st.lists(
        st.tuples(
            secret_keys, st.booleans(), st.binary(min_size=OUTPOINT_SIZE, max_size=OUTPOINT_SIZE)
        ),
        min_size=1,
        max_size=3,
    ),
    other_outpoints=outpoints_strategy,
    recipient_numbers=st.lists(
        st.tuples(st.integers(min_value=1, max_value=3), st.integers(min_value=4, max_value=5)),
        min_size=1,
        max_size=5,
    ),
)
# 6 * G has an odd Y: as a taproot key it counts negated, and the two cancel.
@example(
    inputs=[
        (secret_key(6), False, bytes(OUTPOINT_SIZE)),
        (secret_key(6), True, bytes([1]) * OUTPOINT_SIZE),
    ],
    other_outpoints=[],
    recipient_numbers=[(1, 4)],
)
def test_agrees_with_the_reference(
    inputs: list[tuple[bytes, bool, bytes]],
    other_outpoints: list[bytes],
    recipient_numbers: list[tuple[int, int]],
) -> None:
    reference = bip352.load_reference()
    outpoints = [*other_outpoints, *(input_outpoint for _, _, input_outpoint in inputs)]
    recipients = [(public_key(scan), public_key(spend)) for scan, spend in recipient_numbers]

    reference_outpoints = []
    for serialized in outpoints:
        reference_outpoint = reference.COutPoint()
        reference_outpoint.hash = serialized[:XONLY_PUBKEY_SIZE]
        reference_outpoint.n = int.from_bytes(serialized[XONLY_PUBKEY_SIZE:], "little")
        assert reference_outpoint.serialize() == serialized
        reference_outpoints.append(reference_outpoint)
    expected = reference.create_outputs(
        [(reference.Scalar.from_bytes_checked(key), taproot) for key, taproot, _ in inputs],
        reference_outpoints,
        [
            {
                "address": reference.encode_silent_payment_address(
                    reference.GE.from_bytes_compressed(scan),
                    reference.GE.from_bytes_compressed(spend),
                    hrp="sp",
                ),
                "scan_pub_key": scan.hex(),
                "spend_pub_key": spend.hex(),
            }
            for scan, spend in recipients
        ],
        hrp="sp",
    )

    taproot_keys = [key for key, taproot, _ in inputs if taproot]
    plain_keys = [key for key, taproot, _ in inputs if not taproot]
    if not expected:
        # The reference returns no outputs when the keys sum to zero.
        with pytest.raises(sp.OutputCreationError):
            sp.create_outputs(outpoints, taproot_keys, plain_keys, recipients)
        return
    outputs = sp.create_outputs(outpoints, taproot_keys, plain_keys, recipients)
    assert len(outputs) == len(recipients)
    assert all(len(output) == XONLY_PUBKEY_SIZE for output in outputs)
    assert sorted(output.hex() for output in outputs) == sorted(expected)


def test_the_largest_transaction_is_accepted() -> None:
    full_groups, rest = divmod(MAX_RECIPIENTS, sp.K_MAX)
    recipients: list[Recipient] = []
    for group in range(full_groups + 1):
        size = sp.K_MAX if group < full_groups else rest
        recipients.extend([(public_key(group + 1), public_key(2))] * size)
    assert len(recipients) == MAX_RECIPIENTS
    taproot_keys = [secret_key(3)] * (MAX_INPUTS // 2)
    plain_keys = [secret_key(4)] * (MAX_INPUTS - len(taproot_keys))
    outpoints = [bytes(OUTPOINT_SIZE)] * MAX_INPUTS

    outputs = sp.create_outputs(outpoints, taproot_keys, plain_keys, recipients)
    assert len(set(outputs)) == MAX_RECIPIENTS

    with pytest.raises(sp.InvalidArgumentError, match="recipients must have at most 23255 items"):
        sp.create_outputs(outpoints, taproot_keys, plain_keys, [*recipients, recipients[0]])
    with pytest.raises(sp.InvalidArgumentError, match="outpoints must have at most 24390 items"):
        sp.create_outputs([*outpoints, outpoints[0]], taproot_keys, plain_keys, recipients)
    for name in ("taproot_secret_keys", "plain_secret_keys"):
        too_many = [secret_key(3)] * (MAX_INPUTS + 1)
        arguments = (too_many, []) if name.startswith("taproot") else ([], too_many)
        with pytest.raises(sp.InvalidArgumentError, match=f"{name} must have at most 24390"):
            sp.create_outputs(outpoints, *arguments, recipients)


def test_the_limits_are_the_ones_of_the_compiled_module() -> None:
    assert _native.OUTPOINT_SIZE == OUTPOINT_SIZE
    assert _native.XONLY_PUBKEY_SIZE == XONLY_PUBKEY_SIZE
    assert _native.MAX_INPUTS == MAX_INPUTS
    assert _native.MAX_RECIPIENTS == MAX_RECIPIENTS


def test_no_secret_key_means_no_eligible_input(simple_send: Arguments) -> None:
    outpoints, _, _, recipients = simple_send
    with pytest.raises(sp.NoEligibleInputsError, match="no secret key of an eligible input"):
        sp.create_outputs(outpoints, [], [], recipients)
    with pytest.raises(sp.NoEligibleInputsError, match="no secret key of an eligible input"):
        _native.create_outputs(outpoints[0], (), (), b"".join(recipients[0]))


def test_keys_that_sum_to_zero_give_no_outputs(simple_send: Arguments) -> None:
    outpoints, _, _, recipients = simple_send
    key = 0x1234
    negated_key = group_order() - key
    with pytest.raises(sp.OutputCreationError, match="the input keys sum to zero") as raised:
        sp.create_outputs(outpoints, [], [secret_key(key), secret_key(negated_key)], recipients)
    assert secret_key(key).hex() not in str(raised.value)
    # A taproot key counts with the sign that gives its point an even Y. So a
    # key whose point has an odd Y cancels itself when it is also a plain key,
    odd = next(k for k in range(1, 20) if public_key(k)[0] == ODD_Y_PREFIX)
    with pytest.raises(sp.OutputCreationError, match="the input keys sum to zero"):
        sp.create_outputs(outpoints, [secret_key(odd)], [secret_key(odd)], recipients)
    # and a taproot key and its negation add up to twice one of them.
    assert sp.create_outputs(
        outpoints, [secret_key(key), secret_key(negated_key)], [], recipients
    ) == sp.create_outputs(outpoints, [secret_key(key)] * 2, [], recipients)


def test_secret_keys_out_of_range_are_refused(simple_send: Arguments) -> None:
    outpoints, _, good_keys, recipients = simple_send
    for out_of_range in (0, group_order(), group_order() + 1, 2**256 - 1):
        bad_key = secret_key(out_of_range)
        for taproot_keys, plain_keys in (([bad_key], good_keys[:1]), (good_keys[:1], [bad_key])):
            with pytest.raises(
                sp.InvalidKeyError, match="secret key is zero or not below"
            ) as raised:
                sp.create_outputs(outpoints, taproot_keys, plain_keys, recipients)
            assert bad_key.hex() not in str(raised.value)
            assert good_keys[0].hex() not in str(raised.value)


def test_recipient_keys_that_are_not_points_are_refused(simple_send: Arguments) -> None:
    outpoints, taproot_keys, plain_keys, ((scan_pubkey, spend_pubkey),) = simple_send
    not_a_point = bytes([0x02]) + bytes(_native.PUBLIC_KEY_SIZE - 1)
    uncompressed_prefix = bytes([0x04]) + scan_pubkey[1:]
    for bad_key in (not_a_point, uncompressed_prefix):
        for recipient in ((bad_key, spend_pubkey), (scan_pubkey, bad_key)):
            with pytest.raises(sp.InvalidKeyError, match="public key is not a compressed point"):
                sp.create_outputs(outpoints, taproot_keys, plain_keys, [recipient])


def test_create_outputs_refuses_bad_outpoints(simple_send: Arguments) -> None:
    outpoints, taproot_keys, plain_keys, recipients = simple_send
    for not_a_list in (outpoints[0], None, iter(outpoints)):
        with pytest.raises(sp.InvalidTypeError, match="outpoints must be a list or tuple"):
            sp.create_outputs(not_a_list, taproot_keys, plain_keys, recipients)  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match="outpoints must not be empty"):
        sp.create_outputs([], taproot_keys, plain_keys, recipients)
    with pytest.raises(sp.InvalidTypeError, match=r"outpoints\[1\] must be bytes"):
        sp.create_outputs([outpoints[0], outpoints[1].hex()], taproot_keys, plain_keys, recipients)  # type: ignore[list-item]
    for wrong_size in (OUTPOINT_SIZE - 1, OUTPOINT_SIZE + 1):
        with pytest.raises(sp.InvalidArgumentError, match=r"outpoints\[0\] must be 36 bytes"):
            sp.create_outputs([bytes(wrong_size)], taproot_keys, plain_keys, recipients)
    with pytest.raises(sp.InvalidArgumentError, match="more secret keys than outpoints"):
        sp.create_outputs(outpoints[:1], taproot_keys, plain_keys, recipients)


def test_create_outputs_refuses_bad_secret_keys(simple_send: Arguments) -> None:
    outpoints, _, keys, recipients = simple_send

    def call(name: str, secret_keys: object) -> list[bytes]:
        taproot, plain = (secret_keys, []) if name.startswith("taproot") else ([], secret_keys)
        return sp.create_outputs(outpoints, taproot, plain, recipients)  # type: ignore[arg-type]

    for name in ("taproot_secret_keys", "plain_secret_keys"):
        for not_a_list in (keys[0], None, iter(keys)):
            with pytest.raises(sp.InvalidTypeError, match=f"{name} must be a list or tuple"):
                call(name, not_a_list)
        with pytest.raises(sp.InvalidTypeError, match=rf"{name}\[1\] must be bytes") as raised:
            call(name, [keys[0], keys[1].hex()])
        assert keys[1].hex() not in str(raised.value)
        for wrong_length in (keys[0][:-1], keys[0] + b"\x00"):
            with pytest.raises(sp.InvalidArgumentError, match=rf"{name}\[0\] must be 32 bytes"):
                call(name, [wrong_length])


def test_create_outputs_refuses_bad_recipients(simple_send: Arguments) -> None:
    outpoints, taproot_keys, plain_keys, ((scan_pubkey, spend_pubkey),) = simple_send

    def call(recipients: object) -> list[bytes]:
        return sp.create_outputs(outpoints, taproot_keys, plain_keys, recipients)  # type: ignore[arg-type]

    for not_a_list in (scan_pubkey + spend_pubkey, None, iter([(scan_pubkey, spend_pubkey)])):
        with pytest.raises(sp.InvalidTypeError, match="recipients must be a list or tuple"):
            call(not_a_list)
    with pytest.raises(sp.InvalidArgumentError, match="recipients must not be empty"):
        call([])
    with pytest.raises(sp.InvalidTypeError, match=r"recipients\[0\] must be a list or tuple"):
        call([scan_pubkey + spend_pubkey])
    with pytest.raises(
        sp.InvalidArgumentError, match=r"recipients\[1\] must be a scan and a spend"
    ):
        call([(scan_pubkey, spend_pubkey), (scan_pubkey,)])
    with pytest.raises(sp.InvalidArgumentError, match=r"recipients\[0\] must have at most 2 items"):
        call([(scan_pubkey, spend_pubkey, spend_pubkey)])
    with pytest.raises(sp.InvalidTypeError, match=r"recipients\[0\]\[1\] must be bytes"):
        call([(scan_pubkey, spend_pubkey.hex())])
    with pytest.raises(sp.InvalidArgumentError, match=r"recipients\[0\]\[0\] must be 33 bytes"):
        call([(scan_pubkey[1:], spend_pubkey)])
    assert call([[scan_pubkey, spend_pubkey]]) == call([(scan_pubkey, spend_pubkey)])


def test_the_compiled_module_checks_again(simple_send: Arguments) -> None:
    outpoints, _, keys, ((scan_pubkey, spend_pubkey),) = simple_send
    recipient = scan_pubkey + spend_pubkey
    smallest = min(outpoints)
    one_key_too_many = (keys[0],) * (MAX_INPUTS + 1)
    half = (keys[0],) * (MAX_INPUTS // 2 + 1)
    bad_calls: list[tuple[bytes, tuple[bytes, ...], tuple[bytes, ...], bytes]] = [
        (smallest[1:], (), tuple(keys), recipient),
        (smallest, (), tuple(keys), recipient[1:]),
        (smallest, (), tuple(keys), b""),
        (smallest, one_key_too_many, (), recipient),
        (smallest, (), one_key_too_many, recipient),
        (smallest, half, half, recipient),
        (smallest, (), tuple(keys), recipient * (MAX_RECIPIENTS + 1)),
        (smallest, (keys[0][1:],), (), recipient),
        (smallest, (), (keys[0] + b"\x00",), recipient),
    ]
    for arguments in bad_calls:
        with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
            _native.create_outputs(*arguments)
    with pytest.raises(TypeError, match="a secret key must be bytes"):
        _native.create_outputs(smallest, (keys[0].hex(),), (), recipient)  # type: ignore[arg-type]
    outputs = _native.create_outputs(smallest, (), tuple(keys), recipient)
    assert [outputs] == sp.create_outputs(outpoints, [], keys, [(scan_pubkey, spend_pubkey)])
