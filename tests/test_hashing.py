import hashlib
from pathlib import Path

import pytest

from scanner.collector.hashing import FileTooLargeError, sha256_file


def test_known_vector(tmp_path):
    p = tmp_path / "f"
    p.write_bytes(b"abc")
    assert sha256_file(p) == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


def test_empty_file(tmp_path):
    p = tmp_path / "empty"
    p.write_bytes(b"")
    assert sha256_file(p) == hashlib.sha256(b"").hexdigest()


def test_streaming_matches_oneshot(tmp_path):
    data = bytes(range(256)) * 10000  # 2.56 MB
    p = tmp_path / "big"
    p.write_bytes(data)
    assert sha256_file(p, chunk_size=4096) == hashlib.sha256(data).hexdigest()


def test_size_cap_enforced(tmp_path):
    p = tmp_path / "big"
    p.write_bytes(b"x" * 10000)
    with pytest.raises(FileTooLargeError):
        sha256_file(p, chunk_size=1024, max_bytes=5000)


def test_size_cap_enforced_midstream(tmp_path, monkeypatch):
    """stat() says small, the read says big — the streaming cap must catch it.
    This is the TOCTOU defense-in-depth branch."""
    p = tmp_path / "big"
    p.write_bytes(b"x" * 10000)

    class FakeStat:
        st_size = 100

    monkeypatch.setattr(Path, "stat", lambda self: FakeStat())
    with pytest.raises(FileTooLargeError):
        sha256_file(p, chunk_size=1024, max_bytes=5000)
