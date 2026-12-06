"""The README's examples run, and docs/api.md describes every public name."""

import re
import subprocess
import sys
from pathlib import Path

import pysilentpayments as sp
from pysilentpayments import raw

ROOT = Path(__file__).parent.parent
QUICKSTART = ROOT / "examples" / "quickstart.py"
API_REFERENCE = ROOT / "docs" / "api.md"
RAW_SECTION = "## `pysilentpayments.raw`"
EXCEPTIONS_SECTION = "## Exceptions"


def test_the_quickstart_runs() -> None:
    result = subprocess.run(
        [sys.executable, str(QUICKSTART)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    first_address, labeled_address = result.stdout.splitlines()
    assert first_address.startswith("sp1q")
    assert labeled_address.startswith("sp1q")


def test_the_readme_shows_the_quickstart() -> None:
    readme = (ROOT / "README.md").read_text()
    blocks = re.findall(r"^```python\n(.*?)^```$", readme, flags=re.MULTILINE | re.DOTALL)
    assert len(blocks) > 1
    assert "\n".join(blocks) == QUICKSTART.read_text()


def test_the_api_reference_describes_every_public_name() -> None:
    text = API_REFERENCE.read_text()
    typed, rest = text.split(RAW_SECTION)
    bytes_level, exceptions = rest.split(EXCEPTIONS_SECTION)
    for name in sp.__all__:
        value = getattr(sp, name)
        if name == "raw":
            continue
        if isinstance(value, type) and issubclass(value, Exception):
            assert f"- `{name}`:" in exceptions, name
        elif callable(value):
            assert f"### `{name}`" in typed, name
        else:
            assert f"| `{name}` |" in typed, name
    for name in raw.__all__:
        assert f"### `{name}`" in bytes_level, name
