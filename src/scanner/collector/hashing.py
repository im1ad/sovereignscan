"""Streaming SHA-256. The whole file never enters memory."""
from __future__ import annotations

import hashlib
from pathlib import Path


class FileTooLargeError(Exception):
    """File exceeds the configured size cap."""


def sha256_file(path: Path, chunk_size: int = 1024 * 1024,
                max_bytes: int | None = None) -> str:
    if max_bytes is not None and path.stat().st_size > max_bytes:
        raise FileTooLargeError(f"{path} exceeds {max_bytes} bytes (stat pre-check)")

    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while chunk := f.read(chunk_size):
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                # Defense in depth: file may have grown since stat().
                raise FileTooLargeError(f"{path} exceeded {max_bytes} bytes while hashing")
            h.update(chunk)
    return h.hexdigest()
