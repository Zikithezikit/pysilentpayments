"""The official BIP-352 vectors and reference implementation, from the pinned download.

Nothing here falls back or skips: a file that is missing or differs from
tests/vectors/manifest.json is an error.
"""

import functools
import hashlib
import importlib
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

from pysilentpayments import raw

VECTORS = Path(__file__).parent / "vectors"
SOURCE = "bip352"
VECTOR_FILE = "send_and_receive_test_vectors.json"
SECRET_KEY_SIZE = 32


@functools.cache
def directory() -> Path:
    """Return the directory of the download, after checking every file in it."""
    files = json.loads((VECTORS / "manifest.json").read_text())[SOURCE]["files"]
    root = VECTORS / "external" / SOURCE
    for path, expected in files.items():
        if hashlib.sha256((root / path).read_bytes()).hexdigest() != expected:
            raise RuntimeError(f"{path} differs from the manifest; run scripts/fetch_vectors.py")
    return root


@functools.cache
def load_vectors() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = json.loads((directory() / VECTOR_FILE).read_text())
    return cases


@functools.cache
def load_reference() -> ModuleType:
    """Import the BIP's reference.py, the oracle for differential tests."""
    # reference.py imports its helper modules by bare name.
    sys.path.insert(0, str(directory()))
    return importlib.import_module("reference")


def outpoint(txid: str, vout: int) -> bytes:
    """Serialize an outpoint from a txid as the vectors and block explorers show it."""
    reference = load_reference()
    serialized: bytes = reference.COutPoint(hash=reference.deser_txid(txid), n=vout).serialize()
    return serialized


def secret_key(value: int) -> bytes:
    """Return the 32-byte encoding of a secret key."""
    return value.to_bytes(SECRET_KEY_SIZE, "big")


def public_key(value: int) -> bytes:
    """Return the compressed public key of a secret key, computed by the reference."""
    compressed: bytes = (value * load_reference().G).to_bytes_compressed()
    return compressed


def group_order() -> int:
    order: int = load_reference().GE.ORDER
    return order


def receiving_cases() -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
    """Return `(comment, given, expected)` for each receiving test of the vector file."""
    return [
        (case["comment"], receiving["given"], receiving["expected"])
        for case in load_vectors()
        for receiving in case["receiving"]
    ]


def transaction(data: dict[str, Any]) -> tuple[list[bytes], list[bytes], list[bytes]]:
    """Return the outpoints, input public keys and outputs of a receiving vector."""
    reference = load_reference()
    outpoints: list[bytes] = []
    input_pubkeys: list[bytes] = []
    for vin in data["vin"]:
        outpoints.append(outpoint(vin["txid"], vin["vout"]))
        witness = reference.CTxInWitness().deserialize(reference.from_hex(vin["txinwitness"]))
        pubkey = raw.extract_input_pubkey(
            bytes.fromhex(vin["scriptSig"]),
            witness.scriptWitness.stack,
            bytes.fromhex(vin["prevout"]["scriptPubKey"]["hex"]),
        )
        if pubkey is not None:
            input_pubkeys.append(pubkey)
    return outpoints, input_pubkeys, [bytes.fromhex(output) for output in data["outputs"]]
