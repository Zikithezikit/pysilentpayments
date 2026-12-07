#!/usr/bin/env python3
"""Check that a directory holds exactly the files of a release.

    python scripts/check_dists.py <directory> <version>

A release has the sdist and one wheel for each interpreter and platform
below: the stable ABI wheel, which serves CPython 3.12 and newer, and one
wheel for each free-threaded version, which has no stable ABI. A file that is
missing, extra or of another version fails. Standard library only.
"""

import re
import sys
from pathlib import Path

PROJECT = "pysilentpayments"
# Python and ABI tags, as cibuildwheel builds them (pyproject.toml).
INTERPRETERS = ("cp312-abi3", "cp314-cp314t", "cp315-cp315t")
# Operating system and architecture of each platform the CI runners build for
# (.github/workflows/build.yml).
PLATFORMS = (
    ("manylinux", "x86_64"),
    ("manylinux", "aarch64"),
    ("musllinux", "x86_64"),
    ("musllinux", "aarch64"),
    ("macosx", "x86_64"),
    ("macosx", "arm64"),
    ("win", "amd64"),
    ("win", "arm64"),
)
# One platform tag; a wheel may carry several, joined by dots.
PLATFORM_TAG = re.compile(
    r"(?P<os>manylinux|musllinux|macosx)_\d+_\d+_(?P<arch>\w+)|win_(?P<win>\w+)"
)
# <directory> <version>
ARGUMENTS = 2


def platform(tags: str) -> tuple[str, str] | None:
    """Return the system and architecture of a platform tag, or None if unknown or mixed."""
    found = set()
    for tag in tags.split("."):
        match = PLATFORM_TAG.fullmatch(tag)
        if match is None:
            return None
        found.add(("win", match["win"]) if match["win"] else (match["os"], match["arch"]))
    return found.pop() if len(found) == 1 else None


def problems(names: list[str], version: str) -> list[str]:
    """Return what is wrong with the file names of a release."""
    expected = {(interpreter, *system) for interpreter in INTERPRETERS for system in PLATFORMS}
    sdist = f"{PROJECT}-{version}.tar.gz"
    prefix = f"{PROJECT}-{version}-"
    errors = []
    found = set()
    for name in sorted(names):
        if name == sdist:
            continue
        python, _, rest = name.removeprefix(prefix).removesuffix(".whl").partition("-")
        abi, _, tags = rest.partition("-")
        key = (f"{python}-{abi}", *(platform(tags) or ("?", "?")))
        if not name.startswith(prefix) or not name.endswith(".whl") or key not in expected:
            errors.append(f"unexpected file {name}")
        elif key in found:
            errors.append(f"second wheel for {key}: {name}")
        found.add(key)
    if sdist not in names:
        errors.append(f"missing {sdist}")
    errors.extend(f"missing wheel for {key}" for key in sorted(expected - found))
    return errors


def main(argv: list[str]) -> int:
    if len(argv) != ARGUMENTS:
        print(__doc__, file=sys.stderr)
        return 2
    directory, version = argv
    names = [path.name for path in Path(directory).iterdir()]
    errors = problems(names, version)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"{len(names)} files: the sdist and {len(names) - 1} wheels")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
