import functools
import hashlib
import http.server
import threading

import pytest

from scanner.collector import download
from scanner.collector.hashing import FileTooLargeError


@pytest.fixture
def http_srv(tmp_path):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler,
                                directory=str(tmp_path))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_fetch_streams_and_hashes(http_srv, tmp_path):
    (tmp_path / "src.bin").write_bytes(b"hello download")
    path, sha, size = download.fetch(f"{http_srv}/src.bin", tmp_path / "staging",
                                     max_bytes=1024, allow_private=True)
    assert size == len(b"hello download")
    assert sha == hashlib.sha256(b"hello download").hexdigest()
    assert path.exists()


def test_fetch_cap_fail_closed(http_srv, tmp_path):
    (tmp_path / "big.bin").write_bytes(b"x" * 10000)
    with pytest.raises(FileTooLargeError):
        download.fetch(f"{http_srv}/big.bin", tmp_path / "staging",
                       max_bytes=1000, allow_private=True)
    assert not list((tmp_path / "staging").glob("*.part"))


def test_fetch_refuses_file_scheme(tmp_path):
    src = tmp_path / "s.bin"
    src.write_bytes(b"x")
    with pytest.raises(ValueError):
        download.fetch(src.as_uri(), tmp_path / "staging", max_bytes=1024)


def test_fetch_refuses_private_by_default(http_srv, tmp_path):
    (tmp_path / "src.bin").write_bytes(b"x")
    with pytest.raises(ValueError):
        download.fetch(f"{http_srv}/src.bin", tmp_path / "staging", max_bytes=1024)
