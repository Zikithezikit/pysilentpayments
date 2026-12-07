#!/usr/bin/env python3
"""Fetch libsecp256k1 at the commit pinned in extern/secp256k1.json.

The sources are not committed. They are fetched by commit id into
extern/secp256k1/ (ignored by git) and bundled into the sdist. A tree that is
already present and matches the pin is left alone. Needs git; standard
library only.
"""

import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN = ROOT / "extern" / "secp256k1.json"
TARGET = ROOT / "extern" / "secp256k1"
MARKER = TARGET / ".commit"


def git(*args: str, cwd: Path) -> bytes:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True).stdout


def fetch(repository: str, commit: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        clone = Path(tmp)
        git("init", "--quiet", "--object-format=sha1", cwd=clone)
        git("fetch", "--quiet", "--depth=1", repository, commit, cwd=clone)
        fetched = git("rev-parse", "FETCH_HEAD", cwd=clone).decode().strip()
        if fetched != commit:
            raise SystemExit(f"expected commit {commit}, got {fetched}")
        archive = git("archive", "--format=tar", commit, cwd=clone)
    if TARGET.exists():
        shutil.rmtree(TARGET)
    TARGET.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(TARGET, filter="data")
    MARKER.write_text(commit + "\n")


def main() -> int:
    pin = json.loads(PIN.read_text())
    commit = pin["commit"]
    if MARKER.exists() and MARKER.read_text().strip() == commit:
        return 0
    print(f"fetching libsecp256k1 {pin['tag']} ({commit})")
    fetch(pin["repository"], commit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
