import pytest

from scanner.collector.urlpolicy import validate_url


def test_refuses_non_http_schemes():
    for u in ("file:///etc/shadow", "ftp://x/y", "gopher://x/"):
        with pytest.raises(ValueError):
            validate_url(u)


def test_refuses_missing_host():
    with pytest.raises(ValueError):
        validate_url("http:///path")


def test_refuses_private_and_metadata():
    for u in ("http://127.0.0.1/x", "http://169.254.169.254/latest/meta-data/",
              "http://10.0.0.1/x", "http://192.168.1.1/x", "http://[::1]/x"):
        with pytest.raises(ValueError):
            validate_url(u)


def test_allows_public_literal_ip():
    assert validate_url("http://93.184.216.34/x").scheme == "http"


def test_allow_private_override():
    assert validate_url("http://127.0.0.1/x", allow_private=True)
