"""Fail on a sanitizer report that points at the extension.

    python tools/check_sanitizer_reports.py <directory>

scripts/sanitize.sh runs the test suite with AddressSanitizer, LeakSanitizer
and UndefinedBehaviorSanitizer, which write their reports into a directory,
one file per process. Every AddressSanitizer or UndefinedBehaviorSanitizer
error fails. The interpreter does not free everything at exit, so a leak
fails only when its stack passes through the extension outside of its import:
CPython keeps the strings the module interns while it is imported until the
process ends.
"""

import sys
from pathlib import Path

# A frame in the extension: its file name when it has no symbols, or one of the
# source trees built into it when it has.
EXTENSION_FRAMES = (
    "pysilentpayments/_native.",
    "/src/core/",
    "/src/bindings/",
    "/extern/secp256k1/",
    "/nanobind/",
)
# CPython's call into the module's exec slot, made once, at import.
IMPORT_FRAME = " PyModule_ExecDef "
# LSAN_OPTIONS=exitcode=0 sets the exit code of every sanitizer, so a report is
# the only sign of an error, including leak checking that could not run.
ERROR_MARKERS = (
    "ERROR: AddressSanitizer",
    "runtime error:",
    "LeakSanitizer has encountered a fatal error",
)
LEAK_MARKER = " leak of "


def fails(block: str) -> bool:
    """Tell whether one block of a report is an error or a leak of the extension."""
    if any(marker in block for marker in ERROR_MARKERS):
        return True
    if LEAK_MARKER not in block or IMPORT_FRAME in block:
        return False
    return any(frame in block for frame in EXTENSION_FRAMES)


def problems(report: str) -> list[str]:
    """Return the blocks of one report that should fail the run."""
    return [block for block in report.split("\n\n") if fails(block)]


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    reports = sorted(Path(argv[0]).iterdir())
    failures = [block for path in reports for block in problems(path.read_text())]
    for block in failures:
        print(block, end="\n\n")
    print(f"{len(reports)} reports, {len(failures)} problems")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
