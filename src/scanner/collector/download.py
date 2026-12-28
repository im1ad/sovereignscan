"""Streaming download collector (M6a), built on the shared accumulator."""
from __future__ import annotations

import urllib.request

from .hashing import FileTooLargeError  # re-exported for callers
from .stream import StreamAccumulator


def fetch(url, staging_dir, max_bytes, chunk_size=64 * 1024):
    req = urllib.request.Request(url, headers={"User-Agent": "SovereignScan/0.5"})
    acc = StreamAccumulator(staging_dir, max_bytes)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            while True:
                chunk = resp.read(chunk_size)
                if not chunk:
                    break
                acc.feed(chunk)
        return acc.finish()
    except BaseException:
        acc.abort()   # fail closed: no partial file left behind
        raise
