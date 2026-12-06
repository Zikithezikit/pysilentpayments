"""The fetch script must refuse a file that differs from its pinned hash."""

import hashlib
import json
from pathlib import Path

import fetch_vectors
import pytest

CONTENT = b"vector data"
COMMIT = "0" * 40
SOURCE = {
    "repository": "example/repository",
    "commit": COMMIT,
    "directory": "vectors",
    "files": {"nested/file.json": hashlib.sha256(CONTENT).hexdigest()},
}


def serve(monkeypatch: pytest.MonkeyPatch, data: bytes) -> list[str]:
    requested: list[str] = []

    def download(url: str) -> bytes:
        requested.append(url)
        return data

    monkeypatch.setattr(fetch_vectors, "download", download)
    return requested


def test_matching_file_is_written(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    requested = serve(monkeypatch, CONTENT)
    assert fetch_vectors.fetch(SOURCE, tmp_path) == 0
    assert (tmp_path / "nested" / "file.json").read_bytes() == CONTENT
    host = "https://raw.githubusercontent.com"
    assert requested == [f"{host}/example/repository/{COMMIT}/vectors/nested/file.json"]


def test_present_file_is_not_fetched_again(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    serve(monkeypatch, CONTENT)
    fetch_vectors.fetch(SOURCE, tmp_path)
    requested = serve(monkeypatch, b"changed upstream")
    assert fetch_vectors.fetch(SOURCE, tmp_path) == 0
    assert requested == []


def test_mismatch_is_refused_and_not_written(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    serve(monkeypatch, b"tampered")
    assert fetch_vectors.fetch(SOURCE, tmp_path) == 1
    assert not (tmp_path / "nested" / "file.json").exists()
    assert "SHA-256 mismatch" in capsys.readouterr().out


def test_tampered_local_file_is_replaced_only_by_a_match(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "nested" / "file.json"
    target.parent.mkdir()
    target.write_bytes(b"edited by hand")
    serve(monkeypatch, b"tampered")
    assert fetch_vectors.fetch(SOURCE, tmp_path) == 1
    assert target.read_bytes() == b"edited by hand"
    serve(monkeypatch, CONTENT)
    assert fetch_vectors.fetch(SOURCE, tmp_path) == 0
    assert target.read_bytes() == CONTENT


def test_main_fails_on_a_mismatch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"source": SOURCE}))
    monkeypatch.setattr(fetch_vectors, "MANIFEST", manifest)
    monkeypatch.setattr(fetch_vectors, "EXTERNAL", tmp_path / "external")
    serve(monkeypatch, b"tampered")
    assert fetch_vectors.main() == 1
    serve(monkeypatch, CONTENT)
    assert fetch_vectors.main() == 0
    assert (tmp_path / "external" / "source" / "nested" / "file.json").read_bytes() == CONTENT


def test_the_manifest_pins_a_full_commit_and_full_hashes() -> None:
    manifest = json.loads(fetch_vectors.MANIFEST.read_text())
    for source in manifest.values():
        assert len(source["commit"]) == 40
        assert all(len(digest) == 64 for digest in source["files"].values())
