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

VECTORS = Path(__file__).parent / "vectors"
SOURCE = "bip352"
VECTOR_FILE = "send_and_receive_test_vectors.json"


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
