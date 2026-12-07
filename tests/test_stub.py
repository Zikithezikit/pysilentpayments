"""The committed stub of the compiled module must match what nanobind generates."""

import subprocess
import sys
from pathlib import Path

import pysilentpayments


def test_committed_stub_matches_the_module(tmp_path: Path) -> None:
    generated = tmp_path / "_native.pyi"
    command = [sys.executable, "-m", "nanobind.stubgen", "-q", "-m", "pysilentpayments._native"]
    subprocess.run([*command, "-o", str(generated)], check=True)
    committed = Path(pysilentpayments.__file__).with_name("_native.pyi")
    assert generated.read_text() == committed.read_text()
