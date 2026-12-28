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


def test_attention_unknown_first_and_excludes_low():
    files = [
        {"sha256": "1" * 64, "verdict": "low", "risk_score": 0, "filename": "a"},
        {"sha256": "2" * 64, "verdict": "review", "risk_score": 25, "filename": "b"},
        {"sha256": "3" * 64, "verdict": "high", "risk_score": 95, "filename": "c"},
        {"sha256": "4" * 64, "verdict": "unknown", "risk_score": None, "filename": "d"},
    ]
    out = assessment.attention(files)
    assert [f["verdict"] for f in out] == ["unknown", "high", "review"]


def test_unknown_file_appears_in_attention(cfg, conn, scan_factory):
    sha = "c" * 64
    scan_factory(sha256=sha, verdict="unknown", risk_score=None)
    files = assessment.summarize_all(conn)
    assert any(f["sha256"] == sha for f in assessment.attention(files))


def test_stale_files_flags_old_versions(cfg, conn, scan_factory):
    sha = "b" * 64
    scan_factory(sha256=sha, verdict="low", risk_score=0)   # defaults: old versions
    assert any(r["sha256"] == sha
               for r in assessment.stale_files(conn, "9.9.9", "9.9.9"))


def test_current_versions_not_stale(cfg, conn, scan_factory):
    sha = "d" * 64
    scan_factory(sha256=sha, verdict="low", risk_score=0,
                 scanner_version="9.9.9", rules_version="9.9.9")
    assert not any(r["sha256"] == sha
                   for r in assessment.stale_files(conn, "9.9.9", "9.9.9"))


def test_supersession_clears_stale_false_positive(cfg, conn, scan_factory):
    sha = "e" * 64
    old = scan_factory(sha256=sha, verdict="review", risk_score=60)
    db.insert_findings(conn, old, [{"detector": "filename", "rule_id": "FILE-003",
                                    "severity": "high", "description": "old FP",
                                    "evidence": {}}])
    new = scan_factory(sha256=sha, verdict="low", risk_score=0)
    db.supersede_prior_static_scans(conn, sha, new)
    conn.commit()
    a = assessment.assessment_for_hash(conn, sha)
    assert a["verdict"] == "low"
    assert not any(f["rule_id"] == "FILE-003" for f in a["findings"])
    assert len(a["scan_history"]) == 2      # history preserved, not deleted


def test_behavioral_scan_never_superseded_by_static(cfg, conn, scan_factory):
    sha = "f" * 64
    scan_factory(sha256=sha, verdict="high", risk_score=95,
                 behavioral_status="completed")
    new = scan_factory(sha256=sha, verdict="low", risk_score=0)
    db.supersede_prior_static_scans(conn, sha, new)
    conn.commit()
    a = assessment.assessment_for_hash(conn, sha)
    assert a["verdict"] == "high"           # behavioral evidence survives
