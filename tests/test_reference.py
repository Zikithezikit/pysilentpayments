"""The oracle must agree with the official vectors before anything is compared with it."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import bip352
import pytest

import pysilentpayments

# The reference creates and scans 2324 outputs in pure Python for this case,
# which takes over a minute.
SLOW_CASES = frozenset({"Maximum per-group recipient limit K_max is exceeded (2324 matches)"})


def case_parameters() -> list[Any]:
    parameters = []
    for case in bip352.load_vectors():
        comment = case["comment"]
        slow = any(comment.startswith(prefix) for prefix in SLOW_CASES)
        marks = [pytest.mark.slow] if slow else []
        parameters.append(pytest.param(case, id=comment, marks=marks))
    return parameters


def test_vector_file_has_the_expected_shape() -> None:
    cases = bip352.load_vectors()
    assert len(cases) == 31
    assert sum(len(case["sending"]) for case in cases) == 31
    assert sum(len(case["receiving"]) for case in cases) == 32


def test_slow_cases_exist() -> None:
    slow = [parameter for parameter in case_parameters() if parameter.marks]
    assert len(slow) == len(SLOW_CASES)


@pytest.mark.parametrize("case", case_parameters())
def test_reference_passes_its_own_vectors(case: dict[str, Any], tmp_path: Path) -> None:
    vector_file = tmp_path / "case.json"
    vector_file.write_text(json.dumps([case]))
    script = bip352.directory() / "reference.py"
    result = subprocess.run(
        [sys.executable, str(script), str(vector_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-1] == "All tests passed"


def test_reference_loads_and_agrees_on_k_max() -> None:
    reference = bip352.load_reference()
    assert reference.K_max == pysilentpayments.K_MAX
