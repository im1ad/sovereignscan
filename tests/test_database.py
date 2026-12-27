import json

from scanner.intelligence import database as db


def test_init_idempotent(conn):
    db.init_db(conn)
    db.init_db(conn)


def test_upsert_preserves_first_seen(conn):
    db.upsert_file(conn, "a" * 64, 10, "2026-01-01T00:00:00+00:00")
    db.upsert_file(conn, "a" * 64, 10, "2026-06-01T00:00:00+00:00")
    conn.commit()
    row = conn.execute("SELECT * FROM files").fetchone()
    assert row["first_seen"].startswith("2026-01")
    assert row["last_seen"].startswith("2026-06")


def test_sql_injection_filename_is_just_data(conn, scan_factory):
    evil = "'; DROP TABLE files; --"
    scan_factory(filename=evil)
    conn.commit()
    assert db.latest_scan_for_hash(conn, "c" * 64)["filename"] == evil
    assert conn.execute("SELECT COUNT(*) FROM files").fetchone()[0] == 1


def test_findings_roundtrip(conn, scan_factory):
    sid = scan_factory()
    db.insert_findings(conn, sid, [{
        "detector": "test", "rule_id": "T-001", "severity": "low",
        "description": "example", "evidence": {"entropy": 7.65},
    }])
    conn.commit()
    row = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (sid,)).fetchone()
    assert json.loads(row["evidence_json"])["entropy"] == 7.65


def test_update_scan_assessment(conn, scan_factory):
    sid = scan_factory()
    db.update_scan_assessment(conn, sid, "high", "high", 95)
    conn.commit()
    row = conn.execute(
        "SELECT verdict, risk_level, risk_score FROM scans WHERE id = ?",
        (sid,)).fetchone()
    assert row["verdict"] == "high" and row["risk_score"] == 95
