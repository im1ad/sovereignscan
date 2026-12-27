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


def test_review_prefers_strongest_assessment(cfg, conn, scan_factory):
    from scanner.intelligence import database as db
    sha = "d" * 64
    scan_factory(sha256=sha, verdict="review", risk_score=25)     # static pass
    s2 = scan_factory(sha256=sha, verdict="high", risk_score=95)  # behavioral pass
    db.insert_findings(conn, s2, [{
        "detector": "behavior", "rule_id": "BEH-001", "severity": "high",
        "description": "shadow access", "evidence": {}}])
    conn.commit()
    rv = q.review(sha, cfg)
    assert rv["scan"]["verdict"] == "high"          # not downgraded by static re-scan
    assert any(f["rule_id"] == "BEH-001" for f in rv["findings"])


def test_store_refuses_symlink_and_spares_target(cfg, tmp_path):
    target = tmp_path / "seed.txt"
    target.write_bytes(b"secret")
    link = tmp_path / "evil.bin"
    link.symlink_to(target)
    with pytest.raises(ValueError):
        q.store(link, sha256_file(target), cfg)
    assert target.read_bytes() == b"secret"     # target NOT deleted
    assert link.is_symlink()


def test_release_refuses_symlink_dest(cfg, tmp_path):
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF")
    sha = sha256_file(p)
    q.store(p, sha, cfg)
    elsewhere = tmp_path / "elsewhere.txt"
    elsewhere.write_bytes(b"x")
    dest = tmp_path / "link"
    dest.symlink_to(elsewhere)
    with pytest.raises(FileExistsError):
        q.release(sha, cfg, dest=dest, reason="x")
    assert elsewhere.read_bytes() == b"x"
    dangling = tmp_path / "dangling"
    dangling.symlink_to(tmp_path / "nonexistent")
    with pytest.raises(FileExistsError):
        q.release(sha, cfg, dest=dangling, reason="x")


def test_release_refuses_corrupted_store(cfg, tmp_path):
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF" + b"z" * 32)
    sha = sha256_file(p)
    q.store(p, sha, cfg)
    (cfg.quarantine_dir / f"{sha}.bin").write_bytes(b"corrupt")
    assert q.verify(sha, cfg) is False
    with pytest.raises(q.IntegrityError):
        q.release(sha, cfg, dest=tmp_path / "out", reason="x")


def test_verify_status_distinguishes(cfg, tmp_path):
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF")
    sha = sha256_file(p)
    assert q.verify_status(sha, cfg) == "missing"
    q.store(p, sha, cfg)
    assert q.verify_status(sha, cfg) == "ok"
    (cfg.quarantine_dir / f"{sha}.bin").write_bytes(b"bad")
    assert q.verify_status(sha, cfg) == "corrupt"


def test_discard_corrupt_allowed(cfg, tmp_path):
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF")
    sha = sha256_file(p)
    q.store(p, sha, cfg)
    (cfg.quarantine_dir / f"{sha}.bin").write_bytes(b"bad")
    rec = q.discard(sha, cfg, reason="corrupted in demo")
    assert rec["integrity"] == "corrupt"
    assert not (cfg.quarantine_dir / f"{sha}.bin").exists()
    assert not any(r["sha256"] == sha for r in q.list_held(cfg))


def test_discard_intact_requires_force(cfg, tmp_path):
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF")
    sha = sha256_file(p)
    q.store(p, sha, cfg)
    with pytest.raises(ValueError):
        q.discard(sha, cfg, reason="no force")
    q.discard(sha, cfg, reason="forced", force=True)
    assert not any(r["sha256"] == sha for r in q.list_held(cfg))


def test_list_held_flags_corrupt(cfg, tmp_path):
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF")
    sha = sha256_file(p)
    q.store(p, sha, cfg)
    (cfg.quarantine_dir / f"{sha}.bin").write_bytes(b"bad")
    match = [r for r in q.list_held(cfg) if r["sha256"] == sha]
    assert match and match[0]["integrity"] == "corrupt"
