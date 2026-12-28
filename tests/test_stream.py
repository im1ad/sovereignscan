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


def test_context_manager_cleans_on_exception(tmp_path):
    st = tmp_path / "st"
    with pytest.raises(RuntimeError):
        with StreamAccumulator(st, 1024) as acc:
            acc.feed(b"data")
            raise RuntimeError("boom")
    assert not list(st.glob("*.part"))


def test_context_manager_discards_unfinished(tmp_path):
    st = tmp_path / "st"
    with StreamAccumulator(st, 1024) as acc:
        acc.feed(b"data")
    assert not list(st.glob("*.part"))


def test_finish_twice_raises_clearly(tmp_path):
    acc = StreamAccumulator(tmp_path / "st", 1024)
    acc.feed(b"x")
    acc.finish()
    with pytest.raises(RuntimeError):
        acc.finish()
