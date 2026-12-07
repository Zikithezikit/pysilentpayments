"""The release scripts: the tag and its notes, and the files of a release."""

from pathlib import Path

import check_dists
import pytest
import release_notes

PYPROJECT = '[project]\nname = "pysilentpayments"\nversion = "{version}"\n'
CHANGELOG = """# Changelog

## Unreleased

Nothing yet.

## 1.0.0rc1 - 2026-12-08

### Added

- Everything.

## 0.9.0 - 2026-01-01

- Older things.
"""
VERSION = "1.0.0"
# The wheel files of a release, as cibuildwheel names them on the CI runners.
PLATFORM_TAGS = (
    "manylinux_2_27_x86_64.manylinux_2_28_x86_64",
    "manylinux_2_26_aarch64.manylinux_2_28_aarch64",
    "musllinux_1_2_x86_64",
    "musllinux_1_2_aarch64",
    "macosx_10_14_x86_64",
    "macosx_11_0_arm64",
    "win_amd64",
    "win_arm64",
)
SDIST = f"pysilentpayments-{VERSION}.tar.gz"
WHEELS = [
    f"pysilentpayments-{VERSION}-{interpreter}-{tags}.whl"
    for interpreter in check_dists.INTERPRETERS
    for tags in PLATFORM_TAGS
]


@pytest.mark.parametrize(
    ("version", "prerelease"),
    [("1.0.0", False), ("1.0.0rc1", True), ("2.10.3b2", True), ("0.1.0a1", True)],
)
def test_a_tag_that_matches_the_version_passes(version: str, prerelease: bool) -> None:  # noqa: FBT001
    assert (
        release_notes.check_version(f"v{version}", PYPROJECT.format(version=version)) is prerelease
    )


@pytest.mark.parametrize(
    ("tag", "version", "message"),
    [
        ("v1.0.1", "1.0.0", "does not match"),
        ("1.0.0", "1.0.0", "does not match"),
        ("v1.0.0.dev0", "1.0.0.dev0", "not a release version"),
        ("v1.0.0.post1", "1.0.0.post1", "not a release version"),
        ("v1.0", "1.0", "not a release version"),
    ],
)
def test_other_tags_and_versions_fail(tag: str, version: str, message: str) -> None:
    with pytest.raises(release_notes.ReleaseError, match=message):
        release_notes.check_version(tag, PYPROJECT.format(version=version))


def test_the_notes_are_the_section_of_the_version() -> None:
    assert release_notes.notes("1.0.0rc1", CHANGELOG) == "### Added\n\n- Everything.\n"
    assert release_notes.notes("0.9.0", CHANGELOG) == "- Older things.\n"


def test_a_missing_or_empty_section_fails() -> None:
    with pytest.raises(release_notes.ReleaseError, match="no section"):
        release_notes.notes("1.0.0", CHANGELOG)
    with pytest.raises(release_notes.ReleaseError, match="empty"):
        release_notes.notes("1.0.0", "## 1.0.0 - 2026-12-09\n\n## 0.9.0 - 2026-01-01\n")


def test_main_writes_the_notes_of_the_repository(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "pyproject.toml").write_text(PYPROJECT.format(version="1.0.0rc1"))
    (tmp_path / "CHANGELOG.md").write_text(CHANGELOG)
    monkeypatch.setattr(release_notes, "ROOT", tmp_path)
    notes_file = tmp_path / "notes.md"
    assert release_notes.main(["v1.0.0rc1", str(notes_file)]) == 0
    assert capsys.readouterr().out == "prerelease=true\n"
    assert notes_file.read_text() == "### Added\n\n- Everything.\n"
    assert release_notes.main(["v1.0.0", str(notes_file)]) == 1
    assert "does not match" in capsys.readouterr().err
    assert release_notes.main([]) == 2


def test_a_complete_release_passes() -> None:
    assert len(WHEELS) == len(check_dists.INTERPRETERS) * len(check_dists.PLATFORMS)
    assert check_dists.problems([SDIST, *WHEELS], VERSION) == []


def test_missing_extra_and_duplicate_files_fail() -> None:
    names = [SDIST, *WHEELS[1:], WHEELS[1].replace("2_28", "2_34"), "notes.md"]
    assert check_dists.problems(names, VERSION) == [
        "unexpected file notes.md",
        f"second wheel for ('cp312-abi3', 'manylinux', 'aarch64'): {names[-2]}",
        "missing wheel for ('cp312-abi3', 'manylinux', 'x86_64')",
    ]
    assert check_dists.problems(WHEELS, VERSION) == [f"missing {SDIST}"]


@pytest.mark.parametrize(
    "name",
    [
        f"pysilentpayments-0.9.0-cp312-abi3-{PLATFORM_TAGS[0]}.whl",
        f"pysilentpayments-{VERSION}-cp313-cp313-{PLATFORM_TAGS[0]}.whl",
        f"pysilentpayments-{VERSION}-cp312-abi3-linux_x86_64.whl",
        f"pysilentpayments-{VERSION}-cp312-abi3-manylinux_2_28_x86_64.musllinux_1_2_x86_64.whl",
        f"pysilentpayments-{VERSION}-cp312-abi3-win32.whl",
        f"pysilentpayments-{VERSION}.zip",
    ],
)
def test_wheels_of_other_versions_interpreters_and_platforms_fail(name: str) -> None:
    assert check_dists.problems([SDIST, *WHEELS, name], VERSION) == [f"unexpected file {name}"]


def test_main_checks_a_directory(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for name in (SDIST, *WHEELS):
        (tmp_path / name).touch()
    assert check_dists.main([str(tmp_path), VERSION]) == 0
    assert capsys.readouterr().out == f"25 files: the sdist and {len(WHEELS)} wheels\n"
    (tmp_path / SDIST).unlink()
    assert check_dists.main([str(tmp_path), VERSION]) == 1
    assert check_dists.main([]) == 2
