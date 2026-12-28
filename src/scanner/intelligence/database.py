"""Local intelligence store.

- every query is parameterized: filenames are attacker-controlled strings
- WAL mode, foreign keys ON, schema versioned via PRAGMA user_version
- analyst verdicts are historical records, never permanent trust overrides
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

SCHEMA_VERSION = 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    sha256     TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256            TEXT NOT NULL REFERENCES files(sha256),
    filename          TEXT NOT NULL,
    source_path       TEXT,
    source_url        TEXT,
    file_type         TEXT,
    mime_type         TEXT,
    magic_engine      TEXT,
    scanner_version   TEXT NOT NULL,
    rules_version     TEXT NOT NULL,
    scanned_at        TEXT NOT NULL,
    static_status     TEXT NOT NULL,
    behavioral_status TEXT NOT NULL,
    risk_level        TEXT NOT NULL,
    risk_score        INTEGER,
    verdict           TEXT NOT NULL,
    report_path       TEXT,
    superseded        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_scans_sha ON scans(sha256);
CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    detector      TEXT NOT NULL,
    rule_id       TEXT,
    severity      TEXT NOT NULL,
    description   TEXT NOT NULL,
    evidence_json TEXT
);
CREATE TABLE IF NOT EXISTS behavior_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id      INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    event_time   TEXT,
    event_type   TEXT NOT NULL,
    details_json TEXT
);
CREATE TABLE IF NOT EXISTS analyst_verdicts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256          TEXT NOT NULL REFERENCES files(sha256),
    verdict         TEXT NOT NULL,
    analyst         TEXT NOT NULL,
    note            TEXT,
    created_at      TEXT NOT NULL,
    scanner_version TEXT NOT NULL,
    rules_version   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rules (
    rule_id     TEXT PRIMARY KEY,
    version     TEXT NOT NULL,
    severity    TEXT NOT NULL,
    description TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quarantine (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256            TEXT NOT NULL REFERENCES files(sha256),
    original_path     TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    stored_path       TEXT NOT NULL,
    reason            TEXT,
    quarantined_at    TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'held'
);
CREATE TABLE IF NOT EXISTS quarantine_audit (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    quarantine_id INTEGER NOT NULL REFERENCES quarantine(id),
    action        TEXT NOT NULL,
    acted_at      TEXT NOT NULL,
    detail        TEXT
);
"""


def connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode = WAL")
    conn.executescript(SCHEMA)
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(scans)")}
    if "superseded" not in cols:
        conn.execute("ALTER TABLE scans ADD COLUMN superseded INTEGER NOT NULL DEFAULT 0")
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")  # int constant, not input
    conn.commit()


def upsert_file(conn, sha256: str, size_bytes: int, now: str) -> None:
    conn.execute(
        """INSERT INTO files (sha256, size_bytes, first_seen, last_seen)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(sha256) DO UPDATE SET last_seen = excluded.last_seen""",
        (sha256, size_bytes, now, now),
    )


def insert_scan(conn, *, sha256, filename, source_path, source_url=None,
                file_type, mime_type, magic_engine, scanner_version,
                rules_version, scanned_at, static_status, behavioral_status,
                risk_level, risk_score, verdict) -> int:
    cur = conn.execute(
        """INSERT INTO scans (sha256, filename, source_path, source_url, file_type,
               mime_type, magic_engine, scanner_version, rules_version, scanned_at,
               static_status, behavioral_status, risk_level, risk_score, verdict)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (sha256, filename, source_path, source_url, file_type, mime_type,
         magic_engine, scanner_version, rules_version, scanned_at, static_status,
         behavioral_status, risk_level, risk_score, verdict),
    )
    return cur.lastrowid


def set_report_path(conn, scan_id: int, report_path) -> None:
    conn.execute("UPDATE scans SET report_path = ? WHERE id = ?",
                 (str(report_path), scan_id))


def insert_findings(conn, scan_id: int, findings: list[dict]) -> None:
    conn.executemany(
        """INSERT INTO findings (scan_id, detector, rule_id, severity,
               description, evidence_json) VALUES (?,?,?,?,?,?)""",
        [(scan_id, f["detector"], f.get("rule_id"), f["severity"],
          f["description"], json.dumps(f.get("evidence", {}))) for f in findings],
    )


def recent_scans(conn, limit: int = 20):
    return conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?",
                        (limit,)).fetchall()


def latest_scan_for_hash(conn, sha256: str):
    # Most RECENT scan. quarantine.review() intentionally does NOT use this
    # (it picks the strongest assessment); this serves `dsc report` (latest report).
    return conn.execute(
        "SELECT * FROM scans WHERE sha256 = ? ORDER BY id DESC LIMIT 1",
        (sha256,)).fetchone()


def stats(conn) -> dict:
    return {
        "total_scans": conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
        "unique_files": conn.execute("SELECT COUNT(*) FROM files").fetchone()[0],
        "scans_by_verdict": {
            r["verdict"]: r["n"] for r in conn.execute(
                "SELECT verdict, COUNT(*) AS n FROM scans GROUP BY verdict")
        },
    }


def scan_count_for_hash(conn, sha256: str) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM scans WHERE sha256 = ?", (sha256,)).fetchone()[0]


def latest_analyst_verdict(conn, sha256: str):
    return conn.execute(
        "SELECT * FROM analyst_verdicts WHERE sha256 = ? ORDER BY id DESC LIMIT 1",
        (sha256,)).fetchone()


def insert_analyst_verdict(conn, *, sha256, verdict, analyst, note,
                           created_at, scanner_version, rules_version) -> int:
    cur = conn.execute(
        """INSERT INTO analyst_verdicts (sha256, verdict, analyst, note,
               created_at, scanner_version, rules_version)
           VALUES (?,?,?,?,?,?,?)""",
        (sha256, verdict, analyst, note, created_at, scanner_version, rules_version))
    return cur.lastrowid


def insert_behavior_events(conn, scan_id: int, events: list[dict]) -> None:
    conn.executemany(
        """INSERT INTO behavior_events (scan_id, event_time, event_type, details_json)
           VALUES (?,?,?,?)""",
        [(scan_id, e.get("time"), (e.get("syscall") or "unknown"), json.dumps(e)) for e in events])


def set_behavioral_status(conn, scan_id: int, status: str) -> None:
    conn.execute("UPDATE scans SET behavioral_status = ? WHERE id = ?",
                 (status, scan_id))


def update_scan_assessment(conn, scan_id: int, verdict: str,
                           risk_level: str, risk_score) -> None:
    conn.execute(
        "UPDATE scans SET verdict = ?, risk_level = ?, risk_score = ? WHERE id = ?",
        (verdict, risk_level, risk_score, scan_id))


def insert_quarantine(conn, *, sha256, original_path, original_filename,
                      stored_path, reason, quarantined_at, status) -> int:
    cur = conn.execute(
        """INSERT INTO quarantine (sha256, original_path, original_filename,
               stored_path, reason, quarantined_at, status)
           VALUES (?,?,?,?,?,?,?)""",
        (sha256, original_path, original_filename, stored_path, reason,
         quarantined_at, status))
    return cur.lastrowid


def quarantine_audit(conn, quarantine_id, action, acted_at, detail=""):
    conn.execute(
        "INSERT INTO quarantine_audit (quarantine_id, action, acted_at, detail) "
        "VALUES (?,?,?,?)", (quarantine_id, action, acted_at, detail))


def list_quarantine(conn, status=None):
    if status:
        return conn.execute(
            "SELECT * FROM quarantine WHERE status = ? ORDER BY id DESC",
            (status,)).fetchall()
    return conn.execute("SELECT * FROM quarantine ORDER BY id DESC").fetchall()


def get_quarantine_by_hash(conn, sha256):
    return conn.execute(
        "SELECT * FROM quarantine WHERE sha256 = ? ORDER BY id DESC LIMIT 1",
        (sha256,)).fetchone()


def _set_quarantine_status(conn, qid, status):
    # Internal: prefer set_quarantine_status_audited so changes are audited.
    conn.execute("UPDATE quarantine SET status = ? WHERE id = ?", (status, qid))


def set_quarantine_status_audited(conn, qid, status, action, detail, acted_at):
    quarantine_audit(conn, qid, action, acted_at, detail)
    _set_quarantine_status(conn, qid, status)


def quarantine_audit_for(conn, qid):
    return conn.execute(
        "SELECT * FROM quarantine_audit WHERE quarantine_id = ? ORDER BY id",
        (qid,)).fetchall()


def findings_for_scan(conn, scan_id):
    return conn.execute(
        "SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)).fetchall()


def scans_for_hash(conn, sha256):
    return conn.execute(
        "SELECT * FROM scans WHERE sha256 = ? ORDER BY id", (sha256,)).fetchall()


def supersede_prior_static_scans(conn, sha256, keep_scan_id):
    """A fresh static pass supersedes older STATIC-ONLY scans for this hash.

    Scans carrying behavioral evidence are never superseded by a static pass —
    that would reintroduce the incomplete-analysis blind spot. History is kept;
    superseded rows are excluded from the effective projection, not deleted.
    """
    conn.execute(
        "UPDATE scans SET superseded = 1 "
        "WHERE sha256 = ? AND id < ? AND behavioral_status != 'completed' "
        "AND superseded = 0", (sha256, keep_scan_id))
