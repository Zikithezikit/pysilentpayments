#!/usr/bin/env python3
"""Check a release tag against the version and write its release notes.

    python scripts/release_notes.py <tag> <notes file>

The tag must be "v" followed by the version in pyproject.toml, and the version
a final release or a pre-release (1.0.0, 1.0.0rc1). CHANGELOG.md must have a
section for it, headed "## <version> - <YYYY-MM-DD>"; its text becomes the
notes. Prints "prerelease=true" or "prerelease=false", for $GITHUB_OUTPUT.
Standard library only.
"""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# PEP 440 versions without epoch, post, dev or local parts.
VERSION = re.compile(r"\d+\.\d+\.\d+(?P<pre>(a|b|rc)\d+)?")
HEADING = re.compile(r"## (?P<version>\S+) - \d{4}-\d{2}-\d{2}")
SECTION_PREFIX = "## "

# <tag> <notes file>
ARGUMENTS = 2


class ReleaseError(Exception):
    """The tag, the version or the changelog is not ready for a release."""


def check_version(tag: str, pyproject: str) -> bool:
    """Check the tag against the version. Return whether it is a pre-release."""
    version = tomllib.loads(pyproject)["project"]["version"]
    match = VERSION.fullmatch(version)
    if match is None:
        raise ReleaseError(f"version {version} is not a release version")
    if tag != f"v{version}":
        raise ReleaseError(f"tag {tag} does not match version {version}")
    return match["pre"] is not None


def notes(version: str, changelog: str) -> str:
    """Return the text of the changelog section of a version."""
    lines = changelog.splitlines()
    for index, line in enumerate(lines):
        heading = HEADING.fullmatch(line)
        if heading is None or heading["version"] != version:
            continue
        body = []
        for following in lines[index + 1 :]:
            if following.startswith(SECTION_PREFIX):
                break
            body.append(following)
        text = "\n".join(body).strip()
        if not text:
            raise ReleaseError(f"the changelog section of {version} is empty")
        return text + "\n"
    raise ReleaseError(f"CHANGELOG.md has no section '## {version} - <date>'")


def main(argv: list[str]) -> int:
    if len(argv) != ARGUMENTS:
        print(__doc__, file=sys.stderr)
        return 2
    tag, notes_file = argv
    try:
        prerelease = check_version(tag, (ROOT / "pyproject.toml").read_text())
        text = notes(tag.removeprefix("v"), (ROOT / "CHANGELOG.md").read_text())
    except ReleaseError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    Path(notes_file).write_text(text)
    print(f"prerelease={str(prerelease).lower()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
