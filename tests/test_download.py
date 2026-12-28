import hashlib

import pytest

from scanner.collector import download
from scanner.collector.hashing import FileTooLargeError


def test_fetch_streams_and_hashes(tmp_path):
    src = tmp_path / "src.bin"
    src.write_bytes(b"hello download")
    path, sha, size = download.fetch(src.as_uri(), tmp_path / "staging", max_bytes=1024)
    assert size == len(b"hello download")
    assert sha == hashlib.sha256(b"hello download").hexdigest()
    assert path.exists()


def test_fetch_cap_fail_closed(tmp_path):
    src = tmp_path / "big.bin"
    src.write_bytes(b"x" * 10000)
    with pytest.raises(FileTooLargeError):
        download.fetch(src.as_uri(), tmp_path / "staging", max_bytes=1000)
    assert not (tmp_path / "staging" / "download.part").exists()
