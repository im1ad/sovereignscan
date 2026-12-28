"""Proxy-adapter core (M6b): pure logic for verdict-gated downloads.

No mitmproxy import here — the glue stays a thin, opt-in layer. Design:
stream to disk with a hard cap (never buffer the body), scan, then gate.
FAIL CLOSED: anything other than a completed LOW analysis blocks.
"""
from __future__ import annotations

from ..collector.stream import StreamAccumulator

DOWNLOAD_MIMES = {
    "application/x-dosexec", "application/vnd.microsoft.portable-executable",
    "application/x-elf", "application/x-executable", "application/x-pie-executable",
    "application/x-sharedlib", "application/zip", "application/x-7z-compressed",
    "application/x-rar", "application/gzip", "application/x-tar",
    "application/octet-stream", "application/pdf",
    "application/vnd.android.package-archive", "application/java-archive",
}


def should_intercept(content_type=None, content_disposition=None, url=None):
    if content_disposition and "attachment" in content_disposition.lower():
        return True
    ct = (content_type or "").split(";")[0].strip().lower()
    return ct in DOWNLOAD_MIMES


def decide(verdict, static_status):
    """Only a COMPLETED LOW analysis passes. Everything else blocks."""
    if static_status != "completed":
        return "block"
    return "allow" if verdict == "low" else "block"


class DownloadGate:
    def __init__(self, staging_dir, max_bytes):
        self.acc = StreamAccumulator(staging_dir, max_bytes)

    def feed(self, chunk):
        self.acc.feed(chunk)      # raises FileTooLargeError -> caller blocks

    def finish(self):
        return self.acc.finish()

    def abort(self):
        self.acc.abort()
