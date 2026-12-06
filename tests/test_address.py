"""Address encoding and decoding against the vectors, the reference and the BIP's rules."""

from typing import Any

import bip352
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import pysilentpayments as sp
from pysilentpayments import _native, raw

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
V0_PAYLOAD_SYMBOLS = 106
RESERVED_VERSION = 31


def recipients() -> list[dict[str, Any]]:
    return [
        recipient
        for case in bip352.load_vectors()
        for sending in case["sending"]
        for recipient in sending["given"]["recipients"]
    ]


def receiving_addresses() -> list[str]:
    return [
        address
        for case in bip352.load_vectors()
        for receiving in case["receiving"]
        for address in receiving["expected"]["addresses"]
    ]


def build(hrp: str, version: int, payload: bytes, *, bech32m: bool = True) -> str:
    """Encode any version and payload with the reference's Bech32 code."""
    reference = bip352.load_reference()
    encoding = reference.Encoding.BECH32M if bech32m else reference.Encoding.BECH32
    symbols = [version, *reference.convertbits(payload, 8, 5)]
    address: str = reference.bech32_encode(hrp, symbols, encoding)
    return address


@pytest.fixture(scope="module")
def keys() -> tuple[bytes, bytes]:
    recipient = recipients()[0]
    return bytes.fromhex(recipient["scan_pub_key"]), bytes.fromhex(recipient["spend_pub_key"])


def test_vector_addresses_decode_to_their_keys_and_encode_back() -> None:
    listed = recipients()
    assert len(listed) == 40
    for recipient in listed:
        scan_pubkey = bytes.fromhex(recipient["scan_pub_key"])
        spend_pubkey = bytes.fromhex(recipient["spend_pub_key"])
        assert raw.decode_address(recipient["address"]) == ("sp", 0, scan_pubkey, spend_pubkey)
        assert raw.encode_address(scan_pubkey, spend_pubkey, "sp") == recipient["address"]


def test_receiving_vector_addresses_round_trip() -> None:
    addresses = receiving_addresses()
    assert len(addresses) == 47
    for address in addresses:
        hrp, version, scan_pubkey, spend_pubkey = raw.decode_address(address)
        assert (hrp, version) == ("sp", 0)
        assert raw.encode_address(scan_pubkey, spend_pubkey, hrp) == address


@settings(max_examples=25, deadline=None)
@given(
    scan_key=st.integers(min_value=1, max_value=2**128),
    spend_key=st.integers(min_value=1, max_value=2**128),
    hrp=st.sampled_from(["sp", "tsp"]),
)
def test_agrees_with_the_reference(scan_key: int, spend_key: int, hrp: str) -> None:
    reference = bip352.load_reference()
    scan_point = scan_key * reference.G
    spend_point = spend_key * reference.G
    scan_pubkey = scan_point.to_bytes_compressed()
    spend_pubkey = spend_point.to_bytes_compressed()

    address = raw.encode_address(scan_pubkey, spend_pubkey, hrp)
    assert address == reference.encode_silent_payment_address(scan_point, spend_point, hrp=hrp)
    assert len(address) == len(hrp) + 114
    assert raw.decode_address(address) == (hrp, 0, scan_pubkey, spend_pubkey)
    assert reference.decode_silent_payment_address(address, hrp=hrp) == (scan_point, spend_point)


def test_case_is_ignored_but_not_mixed(keys: tuple[bytes, bytes]) -> None:
    address = raw.encode_address(*keys, "tsp")
    assert raw.decode_address(address.upper()) == ("tsp", 0, *keys)
    with pytest.raises(sp.InvalidAddressError, match="not a Bech32m string"):
        raw.decode_address(address[:1].upper() + address[1:])


@settings(max_examples=200, deadline=None)
@given(position=st.integers(min_value=0, max_value=115), replacement=st.sampled_from(CHARSET))
def test_one_changed_character_is_always_caught(
    keys: tuple[bytes, bytes], position: int, replacement: str
) -> None:
    address = raw.encode_address(*keys, "sp")
    changed = address[:position] + replacement + address[position + 1 :]
    if changed == address:
        return
    with pytest.raises(sp.InvalidAddressError):
        raw.decode_address(changed)


def test_encode_refuses_bad_arguments(keys: tuple[bytes, bytes]) -> None:
    scan_pubkey, spend_pubkey = keys
    with pytest.raises(sp.InvalidTypeError, match="scan_pubkey must be bytes"):
        raw.encode_address(scan_pubkey.hex(), spend_pubkey, "sp")  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidTypeError, match="spend_pubkey must be bytes"):
        raw.encode_address(scan_pubkey, bytearray(spend_pubkey), "sp")  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidArgumentError, match="scan_pubkey must be 33 bytes long"):
        raw.encode_address(scan_pubkey[1:], spend_pubkey, "sp")
    with pytest.raises(sp.InvalidArgumentError, match="spend_pubkey must be 33 bytes long"):
        raw.encode_address(scan_pubkey, spend_pubkey + b"\x00", "sp")
    with pytest.raises(sp.InvalidTypeError, match="hrp must be str"):
        raw.encode_address(scan_pubkey, spend_pubkey, b"sp")  # type: ignore[arg-type]
    for hrp in ("", "bc", "SP", "sp1", "tb"):
        with pytest.raises(sp.InvalidAddressError, match="hrp must be 'sp' or 'tsp'"):
            raw.encode_address(scan_pubkey, spend_pubkey, hrp)


def test_encode_refuses_keys_that_are_not_points(keys: tuple[bytes, bytes]) -> None:
    scan_pubkey, spend_pubkey = keys
    not_a_point = b"\x02" + bytes(32)
    uncompressed_prefix = b"\x04" + scan_pubkey[1:]
    for bad in (not_a_point, uncompressed_prefix, bytes(33)):
        with pytest.raises(sp.InvalidKeyError, match="not a compressed point"):
            raw.encode_address(bad, spend_pubkey, "sp")
        with pytest.raises(sp.InvalidKeyError, match="not a compressed point"):
            raw.encode_address(scan_pubkey, bad, "sp")


def test_decode_refuses_bad_arguments(keys: tuple[bytes, bytes]) -> None:
    address = raw.encode_address(*keys, "sp")
    with pytest.raises(sp.InvalidTypeError, match="address must be str"):
        raw.decode_address(address.encode())  # type: ignore[arg-type]
    with pytest.raises(sp.InvalidAddressError, match="longer than 1023 characters"):
        raw.decode_address("sp1" + "q" * 1021)
    # An accented letter, and the prefix in fullwidth letters.
    for text in ("sp1\u00e9" + address[4:], "\uff53\uff50" + address[2:]):
        with pytest.raises(sp.InvalidAddressError, match="not a Bech32m string"):
            raw.decode_address(text)


def test_decode_refuses_strings_that_are_not_bech32(keys: tuple[bytes, bytes]) -> None:
    address = raw.encode_address(*keys, "sp")
    not_bech32 = [
        "",
        "sp",
        "sp1",
        "sp1qqqqqq",
        address.replace("1", "", 1),
        address[:10] + " " + address[11:],
        address[:10] + "b" + address[11:],
        address + "\n",
    ]
    for text in not_bech32:
        with pytest.raises(sp.InvalidAddressError, match="not a Bech32m string"):
            raw.decode_address(text)


def test_decode_checks_the_checksum(keys: tuple[bytes, bytes]) -> None:
    payload = keys[0] + keys[1]
    assert raw.decode_address(build("sp", 0, payload)) == ("sp", 0, *keys)
    with pytest.raises(sp.InvalidAddressError, match="wrong Bech32m checksum"):
        raw.decode_address(build("sp", 0, payload, bech32m=False))
    address = build("sp", 0, payload)
    with pytest.raises(sp.InvalidAddressError, match="wrong Bech32m checksum"):
        raw.decode_address(address[:-1] + ("q" if address[-1] != "q" else "p"))


def test_decode_refuses_other_prefixes(keys: tuple[bytes, bytes]) -> None:
    payload = keys[0] + keys[1]
    for hrp in ("bc", "tb", "s", "spx", "tsp1", "sprt"):
        with pytest.raises(sp.InvalidAddressError, match="prefix is neither"):
            raw.decode_address(build(hrp, 0, payload))
    # A taproot address is Bech32m too, with another prefix.
    with pytest.raises(sp.InvalidAddressError, match="prefix is neither"):
        raw.decode_address(build("bc", 1, keys[0][1:]))


def test_version_0_carries_exactly_two_keys(keys: tuple[bytes, bytes]) -> None:
    payload = keys[0] + keys[1]
    for bad_payload in (payload + b"\x00", payload[:-1], payload * 2, b""):
        with pytest.raises(sp.InvalidAddressError, match="two 33-byte public keys"):
            raw.decode_address(build("sp", 0, bad_payload))
    # 66 bytes fill 106 symbols with two bits to spare; they must be zero.
    address = build("sp", 0, payload)
    last = CHARSET.index(address[-7])
    padded = address[:-7] + CHARSET[last | 1]
    reference = bip352.load_reference()
    symbols = [CHARSET.index(character) for character in padded[3:]]
    repaired: str = reference.bech32_encode("sp", symbols, reference.Encoding.BECH32M)
    with pytest.raises(sp.InvalidAddressError, match="two 33-byte public keys"):
        raw.decode_address(repaired)


@pytest.mark.parametrize("version", range(1, RESERVED_VERSION))
def test_later_versions_use_the_first_two_keys(keys: tuple[bytes, bytes], version: int) -> None:
    payload = keys[0] + keys[1]
    assert raw.decode_address(build("sp", version, payload)) == ("sp", version, *keys)
    extended = payload + bytes(range(200))
    assert raw.decode_address(build("tsp", version, extended)) == ("tsp", version, *keys)
    with pytest.raises(sp.InvalidAddressError, match="two 33-byte public keys"):
        raw.decode_address(build("sp", version, payload[:-1]))


def test_version_31_is_refused(keys: tuple[bytes, bytes]) -> None:
    with pytest.raises(sp.InvalidAddressError, match="version 31 is reserved"):
        raw.decode_address(build("sp", RESERVED_VERSION, keys[0] + keys[1]))


def test_the_length_limit_is_1023_characters(keys: tuple[bytes, bytes]) -> None:
    assert sp.MAX_ADDRESS_LENGTH == 1023
    payload = keys[0] + keys[1]
    # 3 characters of prefix and separator, the version, 1013 payload symbols, 6 of checksum.
    longest = build("sp", 1, payload + bytes(567))
    assert len(longest) == 1023
    assert raw.decode_address(longest) == ("sp", 1, *keys)
    too_long = build("sp", 1, payload + bytes(568))
    assert len(too_long) > 1023
    with pytest.raises(sp.InvalidAddressError, match="longer than 1023 characters"):
        raw.decode_address(too_long)


def test_decode_refuses_keys_that_are_not_points(keys: tuple[bytes, bytes]) -> None:
    not_a_point = b"\x02" + bytes(32)
    for payload in (not_a_point + keys[1], keys[0] + not_a_point, bytes(66)):
        with pytest.raises(sp.InvalidKeyError, match="not a compressed point"):
            raw.decode_address(build("sp", 0, payload))


def test_the_compiled_module_checks_again(keys: tuple[bytes, bytes]) -> None:
    scan_pubkey, spend_pubkey = keys
    with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
        _native.encode_address(scan_pubkey[1:], spend_pubkey, "sp")
    with pytest.raises(sp.InvalidArgumentError, match="wrong length"):
        _native.encode_address(scan_pubkey, spend_pubkey + b"\x00", "sp")
    with pytest.raises(sp.InvalidAddressError, match="prefix is neither"):
        _native.encode_address(scan_pubkey, spend_pubkey, "bc")
    with pytest.raises(sp.InvalidAddressError, match="longer than 1023 characters"):
        _native.decode_address(b"q" * 1024)
    with pytest.raises(sp.InvalidAddressError, match="not a Bech32m string"):
        _native.decode_address(b"sp1\xc3\xa9qqqqqqq")


def test_typed_addresses_of_the_vectors_round_trip() -> None:
    for address in [recipient["address"] for recipient in recipients()] + receiving_addresses():
        typed = sp.SilentPaymentAddress.decode(address, hrp="sp")
        _, _, scan_pubkey, spend_pubkey = raw.decode_address(address)
        assert typed == sp.SilentPaymentAddress(scan_pubkey, spend_pubkey, "sp")
        assert str(typed) == address


def test_a_typed_address_is_decoded_for_one_network(keys: tuple[bytes, bytes]) -> None:
    testnet = raw.encode_address(*keys, "tsp")
    assert sp.SilentPaymentAddress.decode(testnet, hrp="tsp").hrp == "tsp"
    with pytest.raises(sp.InvalidAddressError, match="not for the network 'sp'"):
        sp.SilentPaymentAddress.decode(testnet, hrp="sp")
    with pytest.raises(sp.InvalidAddressError, match="hrp must be 'sp' or 'tsp'"):
        sp.SilentPaymentAddress.decode(testnet, hrp="bc")
    with pytest.raises(sp.InvalidTypeError, match="hrp must be str"):
        sp.SilentPaymentAddress.decode(testnet, hrp=None)  # type: ignore[arg-type]


def test_a_later_version_decodes_to_a_version_0_address(keys: tuple[bytes, bytes]) -> None:
    typed = sp.SilentPaymentAddress.decode(build("sp", 1, keys[0] + keys[1] + b"\x00"), hrp="sp")
    assert str(typed) == raw.encode_address(*keys, "sp")


def test_a_typed_address_checks_its_keys_and_network(keys: tuple[bytes, bytes]) -> None:
    scan_pubkey, spend_pubkey = keys
    not_a_point = b"\x02" + bytes(32)
    with pytest.raises(sp.InvalidKeyError, match="not a compressed point"):
        sp.SilentPaymentAddress(scan_pubkey, not_a_point, "sp")
    with pytest.raises(sp.InvalidArgumentError, match="scan_pubkey must be 33 bytes"):
        sp.SilentPaymentAddress(scan_pubkey[1:], spend_pubkey, "sp")
    with pytest.raises(sp.InvalidAddressError, match="hrp must be 'sp' or 'tsp'"):
        sp.SilentPaymentAddress(scan_pubkey, spend_pubkey, "tb")
    with pytest.raises(sp.InvalidTypeError, match="spend_pubkey must be bytes"):
        sp.SilentPaymentAddress(scan_pubkey, spend_pubkey.hex(), "sp")  # type: ignore[arg-type]
