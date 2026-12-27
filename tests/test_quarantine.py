from pathlib import Path

from scanner import quarantine as q
from scanner.collector.hashing import sha256_file


def test_store_quarantines_and_verifies(cfg, tmp_path):
    p = tmp_path / "mal.elf"
    p.write_bytes(b"\x7fELF" + b"x" * 64)
    sha = sha256_file(p)
    rec = q.store(p, sha, cfg, reason="test")
    assert not p.exists()                       # original removed after verify
    assert Path(rec["stored_path"]).exists()
    assert q.verify(sha, cfg) is True
    assert any(r["sha256"] == sha for r in q.list_held(cfg))


def test_protected_paths_refused():
    assert q._is_protected(Path("/usr/bin/ls"))
    assert q._is_protected(Path("/etc/passwd"))


def test_verify_missing(cfg):
    assert q.verify("0" * 64, cfg) is False
