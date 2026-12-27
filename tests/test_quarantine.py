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


import pytest


def test_release_restores_and_audits(cfg, tmp_path):
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF" + b"y" * 32)
    sha = sha256_file(p)
    q.store(p, sha, cfg, reason="hold")
    dest = tmp_path / "restored" / "s.elf"
    q.release(sha, cfg, dest=dest, reason="analyst cleared")
    assert dest.exists() and sha256_file(dest) == sha
    assert not (cfg.quarantine_dir / f"{sha}.bin").exists()
    assert not any(r["sha256"] == sha for r in q.list_held(cfg))


def test_release_refuses_protected_dest(cfg, tmp_path):
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF")
    sha = sha256_file(p)
    q.store(p, sha, cfg)
    with pytest.raises(q.ProtectedPathError):
        q.release(sha, cfg, dest=Path("/usr/bin/evil"), reason="x")


def test_release_unknown_hash(cfg):
    with pytest.raises(KeyError):
        q.release("0" * 64, cfg, reason="x")


def test_release_refuses_existing_dest(cfg, tmp_path):
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF")
    sha = sha256_file(p)
    q.store(p, sha, cfg)
    dest = tmp_path / "occupied"
    dest.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        q.release(sha, cfg, dest=dest, reason="x")


def test_review_returns_evidence(cfg, tmp_path):
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF")
    sha = sha256_file(p)
    q.store(p, sha, cfg, reason="hold")
    rv = q.review(sha, cfg)
    assert rv["quarantine"]["status"] == "held"
    assert any(a["action"] == "quarantine" for a in rv["audit"])
