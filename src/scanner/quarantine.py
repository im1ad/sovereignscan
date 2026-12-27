"""Quarantine management (M5). Content-addressed restricted store.

A file is copied into quarantine keyed by SHA-256, integrity-verified, and
only then is the original removed (never for protected system paths).
Every action is audited. The original filename is kept as metadata only —
the stored file gets a neutral hash name, so RTLO/traversal names can't act.
"""
from __future__ import annotations

import os
import shutil
from pathlib import Path

from .collector.hashing import sha256_file
from .collector.metadata import utc_now
from .intelligence import database as db

PROTECTED_PREFIXES = ("/usr", "/bin", "/sbin", "/lib", "/etc", "/boot",
                      "/dev", "/proc", "/sys", "/run")


class IntegrityError(Exception):
    pass


class ProtectedPathError(Exception):
    pass


def _is_protected(path: Path) -> bool:
    rp = str(path.resolve())
    return any(rp == p or rp.startswith(p + "/") for p in PROTECTED_PREFIXES)


def store(path, sha256, cfg, reason="") -> dict:
    raw = Path(path)
    if raw.is_symlink():
        raise ValueError(f"refusing to quarantine symlink: {raw}")
    path = raw.resolve()
    if _is_protected(path):
        raise ProtectedPathError(f"refusing to quarantine protected path: {path}")
    qdir = cfg.quarantine_dir
    qdir.mkdir(parents=True, exist_ok=True)
    os.chmod(qdir, 0o700)
    dest = qdir / f"{sha256}.bin"
    shutil.copy2(path, dest)
    os.chmod(dest, 0o600)
    # Durability: fsync the copy and its directory before deleting the original.
    with open(dest, "rb") as f:
        os.fsync(f.fileno())
    dfd = os.open(qdir, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    # Verify the copy BEFORE removing the original.
    if sha256_file(dest, cfg.hash_chunk_size) != sha256:
        dest.unlink(missing_ok=True)
        raise IntegrityError("quarantine copy failed integrity verification")

    conn = db.connect(cfg.db_path)
    db.init_db(conn)
    try:
        db.upsert_file(conn, sha256, path.stat().st_size, utc_now())
        qid = db.insert_quarantine(
            conn, sha256=sha256, original_path=str(path),
            original_filename=path.name, stored_path=str(dest),
            reason=reason, quarantined_at=utc_now(), status="held")
        db.quarantine_audit(conn, qid, "quarantine", utc_now(), reason)
        conn.commit()
    finally:
        conn.close()
    path.unlink()   # original removed only after verified copy + audit record
    return {"sha256": sha256, "stored_path": str(dest), "quarantine_id": qid}


def verify_status(sha256, cfg) -> str:
    dest = cfg.quarantine_dir / f"{sha256}.bin"
    if not dest.exists():
        return "missing"
    if sha256_file(dest, cfg.hash_chunk_size) != sha256:
        return "corrupt"
    return "ok"


def verify(sha256, cfg) -> bool:
    return verify_status(sha256, cfg) == "ok"


def list_held(cfg):
    conn = db.connect(cfg.db_path)
    db.init_db(conn)
    try:
        rows = db.list_quarantine(conn, status="held")
    finally:
        conn.close()
    annotated = []
    for r in rows:
        d = dict(r)
        d["integrity"] = verify_status(r["sha256"], cfg)
        annotated.append(d)
    return annotated


def release(sha256, cfg, dest=None, reason="", force=False) -> dict:
    conn = db.connect(cfg.db_path)
    db.init_db(conn)
    try:
        rec = db.get_quarantine_by_hash(conn, sha256)
        if rec is None or rec["status"] != "held":
            raise KeyError(f"no held quarantine item for {sha256[:16]}")
        stored = Path(rec["stored_path"])
        if not stored.exists() or sha256_file(stored, cfg.hash_chunk_size) != sha256:
            raise IntegrityError("stored copy failed integrity; refusing release")
        raw_target = Path(dest) if dest else Path(rec["original_path"])
        if raw_target.is_symlink():
            raise FileExistsError(f"refusing to write through symlink: {raw_target}")
        target = raw_target.resolve()
        if _is_protected(target):
            raise ProtectedPathError(f"refusing to release into protected path: {target}")
        if target.exists() and not force:
            raise FileExistsError(f"destination exists (use --force): {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(stored, target)
        os.chmod(target, 0o644)   # restored non-executable; analyst chmods if needed
        if sha256_file(target, cfg.hash_chunk_size) != sha256:
            target.unlink(missing_ok=True)
            raise IntegrityError("restored copy failed integrity")
        db.set_quarantine_status_audited(
            conn, rec["id"], "released", "release",
            f"dest={target} reason={reason}", utc_now())
        conn.commit()
        stored.unlink(missing_ok=True)
        return {"sha256": sha256, "released_to": str(target)}
    finally:
        conn.close()


def review(sha256, cfg) -> dict:
    conn = db.connect(cfg.db_path)
    db.init_db(conn)
    try:
        scans = db.scans_for_hash(conn, sha256)
        # Effective assessment = strongest completed analysis, not merely the
        # latest scan: a static-only re-scan must not hide behavioral evidence.
        scan = max(scans, key=lambda r: (r["risk_score"] or 0, r["id"])) if scans else None
        qrec = db.get_quarantine_by_hash(conn, sha256)
        seen, findings = set(), []
        for s in scans:
            for f in db.findings_for_scan(conn, s["id"]):
                key = (f["detector"], f["rule_id"])
                if key not in seen:
                    seen.add(key)
                    findings.append(f)
        audit = db.quarantine_audit_for(conn, qrec["id"]) if qrec else []
        return {"scan": dict(scan) if scan else None,
                "findings": [dict(f) for f in findings],
                "quarantine": dict(qrec) if qrec else None,
                "audit": [dict(a) for a in audit]}
    finally:
        conn.close()


def discard(sha256, cfg, reason="", force=False) -> dict:
    if not reason:
        raise ValueError("discard requires a reason (audit trail)")
    conn = db.connect(cfg.db_path)
    db.init_db(conn)
    try:
        rec = db.get_quarantine_by_hash(conn, sha256)
        if rec is None or rec["status"] != "held":
            raise KeyError(f"no held quarantine item for {sha256[:16]}")
        integrity = verify_status(sha256, cfg)
        if integrity == "ok" and not force:
            raise ValueError("item is intact; use --force to discard intact evidence")
        db.set_quarantine_status_audited(
            conn, rec["id"], "discarded", "discard",
            f"integrity={integrity} reason={reason}", utc_now())
        conn.commit()
        Path(rec["stored_path"]).unlink(missing_ok=True)
        return {"sha256": sha256, "discarded": True, "integrity": integrity}
    finally:
        conn.close()
