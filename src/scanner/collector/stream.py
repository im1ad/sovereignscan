"""Bounded streaming accumulator: the single implementation of the
memory-safety discipline (audit #6), shared by fetch and the proxy gate.

Lifecycle: feed()* then exactly one of finish() or abort(). Use it as a
context manager to guarantee cleanup — on exception it aborts; on normal exit
without finish() it discards the partial. No orphaned .part files.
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
        self.staging.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.staging, 0o700)
        self.max_bytes = max_bytes
        self.tmp = self.staging / f"{uuid.uuid4().hex[:12]}.part"
        self._out = open(self.tmp, "wb")
        self._h = hashlib.sha256()
        self.total = 0
        self._closed = False
        self._finished = False
        self._aborted = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None or not self._finished:
            self.abort()
        return False

    def feed(self, chunk):
        if self._closed:
            raise RuntimeError("feed() after finish()/abort()")
        self.total += len(chunk)
        if self.total > self.max_bytes:
            raise FileTooLargeError(f"stream exceeded {self.max_bytes} bytes")
        self._h.update(chunk)
        self._out.write(chunk)

    def abort(self):
        if not self._closed:
            self._out.close()
            self._closed = True
        self._aborted = True
        self.tmp.unlink(missing_ok=True)

    def finish(self):
        if self._finished:
            raise RuntimeError("finish() called twice")
        if self._aborted:
            raise RuntimeError("finish() called after abort()")
        if not self._closed:
            self._out.close()
            self._closed = True
        sha = self._h.hexdigest()
        final = self.staging / f"{sha}.bin"
        self.tmp.replace(final)
        os.chmod(final, 0o600)
        self._finished = True
        return final, sha, self.total
