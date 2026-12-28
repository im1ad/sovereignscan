"""Streaming download collector (M6a). Never buffers the whole body.

Enforces a hard size cap DURING the read (audit #6): abort and fail closed if
the stream exceeds max_bytes. Computes SHA-256 incrementally. Writes to a
restricted staging dir; never executes.
"""
from __future__ import annotations

import hashlib
import os
import urllib.request
from pathlib import Path

from .hashing import FileTooLargeError


def fetch(url, staging_dir, max_bytes, chunk_size=64 * 1024):
    staging_dir = Path(staging_dir)
    staging_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(staging_dir, 0o700)
    tmp = staging_dir / "download.part"
    h = hashlib.sha256()
    total = 0
    req = urllib.request.Request(url, headers={"User-Agent": "SovereignScan/0.5"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp, open(tmp, "wb") as out:
            while True:
                chunk = resp.read(chunk_size)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise FileTooLargeError(f"download exceeded {max_bytes} bytes")
                h.update(chunk)
                out.write(chunk)
    except BaseException:
        tmp.unlink(missing_ok=True)   # fail closed: no partial file left behind
        raise
    sha = h.hexdigest()
    final = staging_dir / f"{sha}.bin"
    tmp.replace(final)
    os.chmod(final, 0o600)
    return final, sha, total
