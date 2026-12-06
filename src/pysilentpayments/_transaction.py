"""Transactions, as a recipient and an index server see them."""

import string
from dataclasses import dataclass

from . import _native
from ._errors import InvalidArgumentError
from ._inputs import extract_input_pubkey, spends_future_segwit
from ._light_client import create_tweak_data
from ._validation import (
    require_bytes_at_most,
    require_bytes_sequence,
    require_instance,
    require_instances,
    require_str,
    require_uint32,
)

_TXID_SIZE = 32
# RPCs and block explorers show a txid as hexadecimal digits, in the reverse
# of the byte order a transaction stores it in.
_TXID_HEX_LENGTH = 2 * _TXID_SIZE
_VOUT_SIZE = _native.OUTPOINT_SIZE - _TXID_SIZE
# A taproot output: OP_1, then a push of the 32-byte output key (BIP-341).
_P2TR_PREFIX = bytes([0x51, _native.XONLY_PUBKEY_SIZE])
_P2TR_SIZE = len(_P2TR_PREFIX) + _native.XONLY_PUBKEY_SIZE


@dataclass(frozen=True, slots=True)
class Outpoint:
    """The output an input spends: a txid and an output index.

    `txid` is 64 hexadecimal digits, as RPCs and block explorers show it.
    """

    txid: str
    vout: int

    def __post_init__(self) -> None:
        txid = require_str("txid", self.txid)
        if len(txid) != _TXID_HEX_LENGTH or not all(c in string.hexdigits for c in txid):
            raise InvalidArgumentError(f"txid must be {_TXID_HEX_LENGTH} hexadecimal digits")
        object.__setattr__(self, "txid", txid.lower())
        require_uint32("vout", self.vout)

    def serialize(self) -> bytes:
        """Return the 36 bytes of the outpoint, as a transaction holds them."""
        return bytes.fromhex(self.txid)[::-1] + self.vout.to_bytes(_VOUT_SIZE, "little")


@dataclass(frozen=True, slots=True)
class TxInput:
    """An input of a transaction, with the scriptPubKey of the output it spends.

    `witness` has the items of the witness stack; it is empty for an input
    without a witness.
    """

    outpoint: Outpoint
    script_pubkey: bytes
    script_sig: bytes = b""
    witness: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        require_instance("outpoint", self.outpoint, Outpoint)
        require_bytes_at_most("script_pubkey", self.script_pubkey, _native.MAX_SCRIPT_SIZE)
        require_bytes_at_most("script_sig", self.script_sig, _native.MAX_SCRIPT_SIZE)
        witness = require_bytes_sequence("witness", self.witness, _native.MAX_WITNESS_SIZE)
        object.__setattr__(self, "witness", tuple(witness))


@dataclass(frozen=True, slots=True)
class Transaction:
    """A transaction, as a recipient scans it.

    `inputs` has every input, each with the scriptPubKey of the output it
    spends. `outputs` has the scriptPubKey of every output.
    """

    inputs: tuple[TxInput, ...]
    outputs: tuple[bytes, ...]

    def __post_init__(self) -> None:
        inputs = require_instances("inputs", self.inputs, TxInput, _native.MAX_INPUTS)
        if not inputs:
            raise InvalidArgumentError("inputs must not be empty")
        outputs = require_bytes_sequence(
            "outputs", self.outputs, _native.MAX_SCRIPT_SIZE, max_items=_native.MAX_OUTPUTS
        )
        object.__setattr__(self, "inputs", inputs)
        object.__setattr__(self, "outputs", tuple(outputs))

    def tweak_data(self) -> bytes | None:
        """Return the 33 bytes of tweak data an index server serves for this transaction.

        See BIP-352, "Appendix A: Light Client Support". Returns `None` for a
        transaction that is not a silent payment: one that spends an output
        with a SegWit version above 1, has no eligible input, or whose input
        keys sum to the point at infinity.
        """
        arguments = scan_arguments(self)
        if arguments is None:
            return None
        outpoints, input_pubkeys, _ = arguments
        return create_tweak_data(outpoints, input_pubkeys)


def scan_arguments(transaction: Transaction) -> tuple[list[bytes], list[bytes], list[bytes]] | None:
    """Return the outpoints, the input public keys and the taproot output keys.

    Returns `None` for a transaction that spends an output with a SegWit
    version above 1 (BIP-352, "Scanning silent payment eligible
    transactions").
    """
    inputs = transaction.inputs
    if any(spends_future_segwit(item.script_pubkey) for item in inputs):
        return None
    outpoints = [item.outpoint.serialize() for item in inputs]
    pubkeys = [
        extract_input_pubkey(item.script_sig, item.witness, item.script_pubkey) for item in inputs
    ]
    output_keys = [
        script[len(_P2TR_PREFIX) :]
        for script in transaction.outputs
        if len(script) == _P2TR_SIZE and script.startswith(_P2TR_PREFIX)
    ]
    return outpoints, [key for key in pubkeys if key is not None], output_keys
