"""Paying silent payment addresses, with typed arguments."""

from collections.abc import Sequence
from dataclasses import dataclass

from . import _native
from ._address import SilentPaymentAddress
from ._errors import InvalidAddressError, InvalidArgumentError, InvalidInputError, InvalidKeyError
from ._inputs import spends_future_segwit
from ._secret import Secret
from ._sending import create_outputs as create_output_keys
from ._transaction import Outpoint
from ._validation import require_bytes_at_most, require_instance, require_instances


@dataclass(frozen=True, slots=True)
class SenderInput:
    """An input of the transaction a sender builds.

    `script_pubkey` is the script of the output the input spends.
    `secret_key` is the key that signs for it; for P2TR that is the key with
    the taproot tweak applied. It is `None` for an input that does not count
    toward the shared secret (BIP-352, "Inputs For Shared Secret
    Derivation"): any input but P2TR, P2WPKH, P2SH-P2WPKH and P2PKH, an
    input with an uncompressed key, and a P2TR script path spend whose
    internal key is the point H of BIP-341.
    """

    outpoint: Outpoint
    script_pubkey: bytes
    secret_key: Secret | None

    def __post_init__(self) -> None:
        require_instance("outpoint", self.outpoint, Outpoint)
        require_bytes_at_most("script_pubkey", self.script_pubkey, _native.MAX_SCRIPT_SIZE)
        if self.secret_key is not None:
            require_instance("secret_key", self.secret_key, Secret)


def _split_keys(inputs: tuple[SenderInput, ...]) -> tuple[list[bytes], list[bytes]]:
    """Return the secret keys of the P2TR inputs and those of the other inputs."""
    taproot_keys: list[bytes] = []
    plain_keys: list[bytes] = []
    for index, item in enumerate(inputs):
        if item.secret_key is None:
            continue
        key = bytes(item.secret_key)
        try:
            taproot = _native.match_secret_key(item.script_pubkey, key)
        except InvalidKeyError as error:
            raise InvalidKeyError(f"inputs[{index}]: {error}") from None
        (taproot_keys if taproot else plain_keys).append(key)
    return taproot_keys, plain_keys


def create_outputs(
    inputs: Sequence[SenderInput], recipients: Sequence[SilentPaymentAddress]
) -> list[bytes]:
    """Return the output key for each recipient, in the order of `recipients`.

    This is "Creating outputs" of BIP-352. Each result is the 32-byte x-only
    key of a taproot output, whose scriptPubKey is OP_1 and a push of the key.
    Every output must go into the transaction: if one of several outputs for
    the same scan key is left out, the recipient may not find the others.

    `inputs` has every input of the transaction, including those that do not
    count. Each secret key must sign for the scriptPubKey of its input. The
    recipients must be on the same network; the same address may occur more
    than once and gets an output each time.

    Raises `InvalidKeyError` if a secret key does not sign for its input,
    `InvalidInputError` if an input spends an output with a SegWit version
    above 1, `InvalidAddressError` if the recipients are on different
    networks, `NoEligibleInputsError` if no input has a secret key,
    `RecipientLimitError` if more than `K_MAX` recipients share a scan key,
    and `OutputCreationError` if the secret keys sum to zero.
    """
    items = require_instances("inputs", inputs, SenderInput, _native.MAX_INPUTS)
    if not items:
        raise InvalidArgumentError("inputs must not be empty")
    addresses = require_instances(
        "recipients", recipients, SilentPaymentAddress, _native.MAX_RECIPIENTS
    )
    if len({address.hrp for address in addresses}) > 1:
        raise InvalidAddressError("recipients must all be on the same network")
    # BIP-352, "Scanning silent payment eligible transactions".
    if any(spends_future_segwit(item.script_pubkey) for item in items):
        raise InvalidInputError(
            "a transaction that spends an output with a SegWit version above 1 "
            "cannot pay to silent payment addresses"
        )
    taproot_keys, plain_keys = _split_keys(items)
    return create_output_keys(
        [item.outpoint.serialize() for item in items],
        taproot_keys,
        plain_keys,
        [(address.scan_pubkey, address.spend_pubkey) for address in addresses],
    )
