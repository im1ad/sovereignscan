import pytest

from scanner.collector.hashing import FileTooLargeError
from scanner.integrations import proxy_core as pc


def test_should_intercept():
    assert pc.should_intercept(content_disposition='attachment; filename="x.exe"')
    assert pc.should_intercept(content_type="application/zip")
    assert not pc.should_intercept(content_type="text/html; charset=utf-8")


def test_decide_fail_closed():
    assert pc.decide("low", "completed") == "allow"
    assert pc.decide("review", "completed") == "block"
    assert pc.decide("high", "completed") == "block"
    assert pc.decide("unknown", "completed") == "block"
    assert pc.decide("low", "partial") == "block"   # incomplete never allows


def test_gate_cap(tmp_path):
    g = pc.DownloadGate(tmp_path / "st", 10)
    with pytest.raises(FileTooLargeError):
        g.feed(b"y" * 11)
    g.abort()
    assert not list((tmp_path / "st").glob("*.part"))


def test_intercepts_correctly_typed_executables():
    assert pc.should_intercept(content_type="application/x-msdownload")
    assert pc.should_intercept(content_type="application/x-msi")


def test_unknown_type_intercepted_by_default():
    assert pc.should_intercept() is True
    assert pc.should_intercept(content_type="application/x-unknown-thing") is True
    assert pc.should_intercept(content_type="text/html") is False
