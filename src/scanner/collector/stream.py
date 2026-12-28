"""Bounded streaming accumulator: the single implementation of the
memory-safety discipline (audit #6). Used by both the fetch collector and the
proxy gate, so cap/hash behaviour can never drift between them.
"""
from __future__ import annotations

import hashlib
import os
import uuid
from pathlib import Path

from .hashing import FileTooLargeError


class StreamAccumulator:
    def __init__(self, staging_dir, max_bytes):
        self.staging = Path(staging_dir)
        self.staging.mkdir(parents=True, exist_ok=True)
        os.chmod(self.staging, 0o700)
        self.max_bytes = max_bytes
        self.tmp = self.staging / f"{uuid.uuid4().hex[:12]}.part"
        self._out = open(self.tmp, "wb")
        self._h = hashlib.sha256()
        self.total = 0
        self._closed = False

    def feed(self, chunk):
        self.total += len(chunk)
        if self.total > self.max_bytes:
            raise FileTooLargeError(f"stream exceeded {self.max_bytes} bytes")
        self._h.update(chunk)
        self._out.write(chunk)

    def abort(self):
        if not self._closed:
            self._out.close()
            self._closed = True
        self.tmp.unlink(missing_ok=True)

    def finish(self):
        if not self._closed:
            self._out.close()
            self._closed = True
        sha = self._h.hexdigest()
        final = self.staging / f"{sha}.bin"
        self.tmp.replace(final)
        os.chmod(final, 0o600)
        return final, sha, self.total
