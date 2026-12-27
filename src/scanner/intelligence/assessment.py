"""Canonical read projection: the 'current state' of a hash.

Scans stay append-only (the audit trail). This is the single read-model that
report / export / dashboard / review all consume. Effective assessment =
strongest completed analysis; findings unioned across all scans. A hash with
quarantine/analyst evidence but no scan still projects (verdict=unknown).
"""
from __future__ import annotations

from . import database as db


def assessment_for_hash(conn, sha256):
    scans = db.scans_for_hash(conn, sha256)
    qrec = db.get_quarantine_by_hash(conn, sha256)
    analyst = db.latest_analyst_verdict(conn, sha256)
    file_row = conn.execute("SELECT * FROM files WHERE sha256 = ?", (sha256,)).fetchone()
    if not scans and qrec is None and analyst is None and file_row is None:
        return None
    effective = max(scans, key=lambda r: (r["risk_score"] or 0, r["id"])) if scans else None
    seen, findings = set(), []
    for s in scans:
        for f in db.findings_for_scan(conn, s["id"]):
            key = (f["detector"], f["rule_id"])
            if key not in seen:
                seen.add(key)
                findings.append(dict(f))
    audit = db.quarantine_audit_for(conn, qrec["id"]) if qrec else []
    return {
        "sha256": sha256,
        "file": dict(file_row) if file_row else None,
        "effective_scan": dict(effective) if effective else None,
        "verdict": effective["verdict"] if effective else "unknown",
        "risk_score": effective["risk_score"] if effective else None,
        "findings": findings,
        "analyst_verdict": dict(analyst) if analyst else None,
        "quarantine": dict(qrec) if qrec else None,
        "quarantine_audit": [dict(a) for a in audit],
        "scan_history": [dict(s) for s in scans],
    }
