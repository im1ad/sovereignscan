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
    path = Path(path).resolve()
    if _is_protected(path):
        raise ProtectedPathError(f"refusing to quarantine protected path: {path}")
    qdir = cfg.quarantine_dir
    qdir.mkdir(parents=True, exist_ok=True)
    os.chmod(qdir, 0o700)
    dest = qdir / f"{sha256}.bin"
    shutil.copy2(path, dest)
    os.chmod(dest, 0o600)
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


def verify(sha256, cfg) -> bool:
    dest = cfg.quarantine_dir / f"{sha256}.bin"
    return dest.exists() and sha256_file(dest, cfg.hash_chunk_size) == sha256


def list_held(cfg):
    conn = db.connect(cfg.db_path)
    db.init_db(conn)
    try:
        return db.list_quarantine(conn, status="held")
    finally:
        conn.close()
