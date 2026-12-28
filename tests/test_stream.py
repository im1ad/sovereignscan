import hashlib

import pytest

from scanner.collector.hashing import FileTooLargeError
from scanner.collector.stream import StreamAccumulator


def test_accumulator_hashes_and_finishes(tmp_path):
    acc = StreamAccumulator(tmp_path / "st", 1024)
    acc.feed(b"hello ")
    acc.feed(b"world")
    path, sha, size = acc.finish()
    assert size == 11
    assert sha == hashlib.sha256(b"hello world").hexdigest()
    assert path.read_bytes() == b"hello world"


def test_accumulator_cap_fail_closed(tmp_path):
    acc = StreamAccumulator(tmp_path / "st", 10)
    with pytest.raises(FileTooLargeError):
        acc.feed(b"x" * 11)
    acc.abort()
    assert not list((tmp_path / "st").glob("*.part"))


def test_abort_removes_partial(tmp_path):
    acc = StreamAccumulator(tmp_path / "st", 1024)
    acc.feed(b"partial")
    acc.abort()
    assert not list((tmp_path / "st").glob("*.part"))
