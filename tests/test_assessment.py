from scanner.intelligence import assessment, database as db


def test_projection_strongest_and_union(cfg, conn, scan_factory):
    sha = "e" * 64
    scan_factory(sha256=sha, verdict="review", risk_score=25)
    s2 = scan_factory(sha256=sha, verdict="high", risk_score=95)
    db.insert_findings(conn, s2, [{"detector": "behavior", "rule_id": "BEH-001",
                                   "severity": "high", "description": "x", "evidence": {}}])
    conn.commit()
    a = assessment.assessment_for_hash(conn, sha)
    assert a["verdict"] == "high"
    assert any(f["rule_id"] == "BEH-001" for f in a["findings"])
    assert len(a["scan_history"]) == 2


def test_projection_unknown_hash(cfg, conn):
    assert assessment.assessment_for_hash(conn, "f" * 64) is None


def test_projection_quarantine_only(cfg, conn, tmp_path):
    from scanner import quarantine as q
    from scanner.collector.hashing import sha256_file
    p = tmp_path / "s.elf"
    p.write_bytes(b"\x7fELF")
    sha = sha256_file(p)
    q.store(p, sha, cfg, reason="hold")
    a = assessment.assessment_for_hash(conn, sha)
    assert a is not None
    assert a["effective_scan"] is None       # no scan, but evidence exists
    assert a["quarantine"]["status"] == "held"
    assert a["verdict"] == "unknown"         # fail-closed, not "clean"


def test_summarize_all_one_row_per_file(cfg, conn, scan_factory):
    sha = "a" * 64
    scan_factory(sha256=sha, verdict="low", risk_score=0)
    scan_factory(sha256=sha, verdict="high", risk_score=95)
    rows = [r for r in assessment.summarize_all(conn) if r["sha256"] == sha]
    assert len(rows) == 1                 # per FILE, not per scan
    assert rows[0]["verdict"] == "high"   # effective, not latest
