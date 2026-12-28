"""Streaming download collector (M6a), built on the shared accumulator.

Hardened: scheme allowlist + SSRF guard, redirects refused, per-read socket
timeout AND a total wall-clock deadline (a server dribbling one byte every
29s cannot hold the connection open indefinitely).
"""
from __future__ import annotations

import time
import urllib.request

from .hashing import FileTooLargeError  # re-exported for callers
from .stream import StreamAccumulator
from .urlpolicy import validate_url


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"refusing redirect ({code}) to {newurl!r}; "
                         "fetch the final URL explicitly")


def fetch(url, staging_dir, max_bytes, chunk_size=64 * 1024,
          allow_private=False, total_timeout=300, read_timeout=15):
    validate_url(url, allow_private=allow_private)
    req = urllib.request.Request(url, headers={"User-Agent": "SovereignScan/0.5"})
    opener = urllib.request.build_opener(_RefuseRedirects)
    acc = StreamAccumulator(staging_dir, max_bytes)
    deadline = time.monotonic() + total_timeout
    try:
        with opener.open(req, timeout=read_timeout) as resp:
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("download exceeded total time budget")
                chunk = resp.read(chunk_size)
                if not chunk:
                    break
                acc.feed(chunk)
        return acc.finish()
    except BaseException:
        acc.abort()   # fail closed: no partial file left behind
        raise
