"""Receiving silent payments, with typed arguments."""

from dataclasses import dataclass, field
from typing import NamedTuple

from . import _native
from ._address import SilentPaymentAddress, encode_address
from ._errors import InternalError, InvalidArgumentError, InvalidLabelError, InvalidTypeError
from ._labels import create_label, create_labeled_spend_pubkey
from ._light_client import create_candidate_outputs
from ._receiving import scan_outputs
from ._secret import Secret
from ._transaction import Transaction, scan_arguments
from ._validation import require_bytes, require_instance, require_uint32


@dataclass(frozen=True, slots=True)
class FoundOutput:
    """An output that pays a receiver.

    `output` is its 32-byte x-only key. The secret key that spends it is the
    spend key plus `tweak`, modulo the group order. `label` is the number of
    the label it was paid to, or `None` for the address without a label.
    """

    output: bytes
    tweak: Secret
    label: int | None

    def __post_init__(self) -> None:
        require_bytes("output", self.output, _native.XONLY_PUBKEY_SIZE)
        require_instance("tweak", self.tweak, Secret)
        if self.label is not None:
            require_uint32("label", self.label)


class _Label(NamedTuple):
    m: int
    label: bytes
    tweak: Secret
    labeled_spend_pubkey: bytes


def _require_label_numbers(labels: object) -> tuple[int, ...]:
    """Return the label numbers sorted and without repetition, after checking them."""
    if not isinstance(labels, (list, tuple)):
        raise InvalidTypeError(f"labels must be a list or tuple, not {type(labels).__name__}")
    if len(labels) > _native.MAX_LABELS:
        raise InvalidArgumentError(f"labels must have at most {_native.MAX_LABELS} items")
    return tuple(sorted({require_uint32(f"labels[{index}]", m) for index, m in enumerate(labels)}))


@dataclass(frozen=True, slots=True)
class Receiver:
    """A recipient of silent payments: its addresses, and scanning for its outputs.

    `scan_key` is the secret scan key. `spend_pubkey` is the spend public key:
    the spend key itself is not needed and can stay offline. `hrp` is `"sp"`
    for mainnet and `"tsp"` for the test networks. `labels` has the numbers
    of the labels to scan for; `CHANGE_LABEL_M` is the change label.
    `scan_pubkey` is computed from the scan key.
    """

    scan_key: Secret
    spend_pubkey: bytes
    hrp: str
    labels: tuple[int, ...] = ()
    scan_pubkey: bytes = field(init=False, compare=False)
    _label_table: tuple[_Label, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        require_instance("scan_key", self.scan_key, Secret)
        scan_pubkey = self.scan_key.public_key()
        # Encoding checks the spend public key and the network.
        encode_address(scan_pubkey, self.spend_pubkey, self.hrp)
        labels = _require_label_numbers(self.labels)
        table: list[_Label] = []
        for m in labels:
            label, tweak = create_label(bytes(self.scan_key), m)
            labeled = create_labeled_spend_pubkey(self.spend_pubkey, label)
            table.append(_Label(m, label, Secret(tweak), labeled))
        object.__setattr__(self, "labels", labels)
        object.__setattr__(self, "scan_pubkey", scan_pubkey)
        object.__setattr__(self, "_label_table", tuple(table))

    def address(self, label: int | None = None) -> SilentPaymentAddress:
        """Return the address of this receiver, or its address with a label.

        `label` must be one of `labels`, so that a scan finds what is paid to
        the address. The change label is for the wallet's own change outputs:
        do not hand out its address.
        """
        if label is None:
            return SilentPaymentAddress(self.scan_pubkey, self.spend_pubkey, self.hrp)
        require_uint32("label", label)
        for entry in self._label_table:
            if entry.m == label:
                return SilentPaymentAddress(self.scan_pubkey, entry.labeled_spend_pubkey, self.hrp)
        raise InvalidLabelError("label is not one of the labels of this receiver")

    def scan(self, transaction: Transaction) -> list[FoundOutput]:
        """Return the outputs of `transaction` that pay this receiver.

        This is "Scanning" of BIP-352. The result is empty for a transaction
        that is not a silent payment, including one that spends an output with
        a SegWit version above 1.
        """
        require_instance("transaction", transaction, Transaction)
        arguments = scan_arguments(transaction)
        if arguments is None:
            return []
        outpoints, input_pubkeys, output_keys = arguments
        found = scan_outputs(
            outpoints,
            input_pubkeys,
            output_keys,
            bytes(self.scan_key),
            self.spend_pubkey,
            labels={entry.label: bytes(entry.tweak) for entry in self._label_table},
        )
        numbers: dict[bytes | None, int | None] = {None: None}
        numbers.update((entry.label, entry.m) for entry in self._label_table)
        if any(label not in numbers for _, _, label in found):
            raise InternalError("an output was found with a label that was not given")
        return [
            FoundOutput(output, Secret(tweak), numbers[label]) for output, tweak, label in found
        ]

    def candidate_outputs(
        self, tweak_data: bytes, *, k: int = 0
    ) -> tuple[Secret, dict[bytes, int | None]]:
        """Return the output keys that would pay this receiver, for a light client.

        `tweak_data` is what an index server serves for a transaction
        (`Transaction.tweak_data`). Returns `(t_k, candidates)`: `candidates`
        maps the 32-byte x-only key of each output that would pay this
        receiver at `k` to its label number, or to `None` for the address
        without a label. Look for them with `k = 0` first and the next `k`
        after each match. The secret key of a matching output is the spend key
        plus `t_k`, plus the label tweak from `raw.create_label` for a label.
        """
        spend_pubkeys = [self.spend_pubkey]
        spend_pubkeys.extend(entry.labeled_spend_pubkey for entry in self._label_table)
        numbers: list[int | None] = [None]
        numbers.extend(entry.m for entry in self._label_table)
        t_k, candidates = create_candidate_outputs(
            bytes(self.scan_key), tweak_data, spend_pubkeys, k=k
        )
        if len(candidates) != len(numbers):
            raise InternalError("there is not one candidate output per spend public key")
        return Secret(t_k), dict(zip(candidates, numbers, strict=True))
