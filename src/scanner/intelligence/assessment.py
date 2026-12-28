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
    active = [s for s in scans if not s["superseded"]] or scans
    effective = max(active, key=lambda r: (r["risk_score"] or 0, r["id"])) if active else None
    seen, findings = set(), []
    for s in active:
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


def summarize_all(conn):
    """One row per FILE (not per scan), using the effective assessment."""
    out = []
    for row in conn.execute("SELECT sha256 FROM files ORDER BY sha256").fetchall():
        sha = row["sha256"]
        a = assessment_for_hash(conn, sha)
        if a is None:
            continue
        eff = a.get("effective_scan") or {}
        q = a.get("quarantine")
        name = eff.get("filename") or (q.get("original_filename") if q else "?")
        out.append({"sha256": sha, "verdict": a["verdict"],
                    "risk_score": a["risk_score"], "filename": name})
    return out


ATTENTION_VERDICTS = ("unknown", "high", "review")


def triage_key(f):
    """Triage ordering policy: UNKNOWN first.

    An unassessed file is unresolved risk — not a low score. If the queue grows
    and confirmed-bad should lead instead, change this one function.
    """
    if f["verdict"] == "unknown":
        return (0, 0)
    return (1, -(f["risk_score"] or 0))


def attention(files):
    """Files needing analyst attention. LOW is excluded; UNKNOWN is NOT."""
    out = [f for f in files if f["verdict"] in ATTENTION_VERDICTS]
    out.sort(key=triage_key)
    return out


def stale_files(conn, scanner_version, rules_version):
    """Files whose effective assessment is unassessed or from older code/rules.

    Reassessment is always possible: scans are append-only and versioned, so a
    new pass never overwrites history — and because the projection picks the
    strongest analysis, re-scanning can raise a verdict but never lower it.
    """
    out = []
    for row in conn.execute("SELECT sha256 FROM files ORDER BY sha256").fetchall():
        sha = row["sha256"]
        a = assessment_for_hash(conn, sha)
        if a is None:
            continue
        eff = a.get("effective_scan") or {}
        reasons = []
        if a["verdict"] == "unknown":
            reasons.append("unassessed")
        if eff.get("scanner_version") != scanner_version:
            reasons.append("scanner %s" % eff.get("scanner_version"))
        if eff.get("rules_version") != rules_version:
            reasons.append("rules %s" % eff.get("rules_version"))
        if not reasons:
            continue
        q = a.get("quarantine")
        name = eff.get("filename") or (q.get("original_filename") if q else "?")
        out.append({"sha256": sha, "filename": name, "verdict": a["verdict"],
                    "reasons": reasons,
                    "source_path": eff.get("source_path"),
                    "stored_path": (q or {}).get("stored_path"),
                    "held": bool(q and q.get("status") == "held")})
    return out
