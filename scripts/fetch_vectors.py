#!/usr/bin/env python3
"""Download the external test files named in tests/vectors/manifest.json.

The BIP-352 test vectors and reference implementation are never committed.
Each file is fetched from the pinned commit of its upstream repository into
tests/vectors/external/<source>/, which git ignores, and checked against the
SHA-256 in the manifest. A file that is already present and matches is left
alone. A download that does not match is never written and the script fails,
so a changed upstream file or a changed pin is never used silently. Standard
library only.
"""

import hashlib
import json
import sys
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "tests" / "vectors" / "manifest.json"
EXTERNAL = ROOT / "tests" / "vectors" / "external"
RAW_URL = "https://raw.githubusercontent.com/{repository}/{commit}/{directory}/{path}"
TIMEOUT_SECONDS = 60


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str) -> bytes:
    # The scheme is fixed by RAW_URL; the manifest only fills in path segments.
    with urllib.request.urlopen(url, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
        data: bytes = response.read()
    return data


def fetch(source: dict[str, Any], directory: Path) -> int:
    """Fetch the files of one source into a directory. Return the number of mismatches."""
    failures = 0
    for path, expected in source["files"].items():
        target = directory / path
        if target.exists() and sha256(target.read_bytes()) == expected:
            continue
        url = RAW_URL.format(
            repository=source["repository"],
            commit=source["commit"],
            directory=source["directory"],
            path=path,
        )
        print(f"fetching {url}")
        data = download(url)
        actual = sha256(data)
        if actual != expected:
            print(f"SHA-256 mismatch for {url}: expected {expected}, got {actual}")
            failures += 1
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return failures


def main() -> int:
    manifest = json.loads(MANIFEST.read_text())
    failures = sum(fetch(source, EXTERNAL / name) for name, source in manifest.items())
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
