import hashlib

from scanner.intelligence import database as db
from scanner.main import scan_file


def test_scan_pipeline_never_says_clean(cfg, tmp_path):
    p = tmp_path / "invoice.pdf.exe"
    p.write_bytes(b"MZ" + b"\x00" * 128)
    report, rp = scan_file(p, cfg)

    # M3 contract: FILE-001 (medium, 25) -> REVIEW. "clean" is not in the vocabulary.
    assert report["verdict"] == "review"
    assert report["verdict"] in {"low", "review", "high", "unknown"}
    assert report["sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    assert rp.is_file()
    assert oct(rp.stat().st_mode & 0o777) == "0o600"

    conn = db.connect(cfg.db_path)
    assert db.latest_scan_for_hash(conn, report["sha256"]) is not None
    conn.close()


def test_symlink_content_policy(cfg, tmp_path):
    """Hash and file type must describe the same bytes (the target),
    while metadata records that a symlink was presented."""
    target = tmp_path / "real.bin"
    target.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)
    link = tmp_path / "ls"
    link.symlink_to(target)

    report, _ = scan_file(link, cfg)

    assert report["metadata"]["is_symlink"] is True
    assert report["metadata"]["resolved_path"] == str(target.resolve())
    assert "ELF" in report["file_type"]
    assert report["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()


def test_pipeline_records_findings(cfg, tmp_path):
    p = tmp_path / "invoice.pdf.exe"
    p.write_bytes(b"MZ" + b"\x00" * 128)
    report, _ = scan_file(p, cfg)
    rule_ids = {f["rule_id"] for f in report["findings"]}
    assert "FILE-001" in rule_ids
    assert report["verdict"] == "review"   # M3: findings feed the decision engine

    q = tmp_path / "statement.pdf"
    q.write_bytes(b"MZ" + b"\x00" * 128)
    report2, _ = scan_file(q, cfg)
    assert "FILE-003" in {f["rule_id"] for f in report2["findings"]}

    conn = db.connect(cfg.db_path)
    n = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    conn.close()
    assert n >= 2


def test_pipeline_archive_findings(cfg, tmp_path):
    import zipfile
    p = tmp_path / "photos.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("../escape.sh", "x")
    report, _ = scan_file(p, cfg)
    assert "ARC-001" in {f["rule_id"] for f in report["findings"]}
    assert report["verdict"] == "review"   # ARC-001 high = 60


def test_pipeline_decides_review(cfg, tmp_path):
    p = tmp_path / "statement.pdf"
    p.write_bytes(b"MZ" + b"\x00" * 128)
    report, _ = scan_file(p, cfg)
    assert report["verdict"] == "review"
    assert report["risk"]["score"] == 60


def test_pipeline_analyst_malicious_escalates(cfg, tmp_path):
    from scanner.collector.metadata import utc_now
    p = tmp_path / "bad.pdf"
    p.write_bytes(b"MZ" + b"\x00" * 128)
    report, _ = scan_file(p, cfg)
    conn = db.connect(cfg.db_path)
    db.insert_analyst_verdict(conn, sha256=report["sha256"], verdict="malicious",
        analyst="imad", note="confirmed in lab", created_at=utc_now(),
        scanner_version="0.4.0", rules_version="0.2.0")
    conn.commit()
    conn.close()
    report2, _ = scan_file(p, cfg)
    assert report2["verdict"] == "high"


def test_pipeline_clean_text_is_low(cfg, tmp_path):
    p = tmp_path / "notes.txt"
    p.write_bytes(b"meeting notes, plain text\n")
    report, _ = scan_file(p, cfg)
    assert report["verdict"] == "low"


def test_pipeline_parser_failure_is_unknown(cfg, tmp_path, monkeypatch):
    """PERMANENT invariant: incomplete analysis must never become trust.
    No milestone may ever break this."""
    p = tmp_path / "notes.txt"
    p.write_bytes(b"plain text")
    monkeypatch.setattr(
        "scanner.static_analysis.strings.analyze_strings",
        lambda path: ("error", []))
    report, _ = scan_file(p, cfg)
    assert report["analysis"]["static"] == "partial"
    assert report["verdict"] == "unknown"
