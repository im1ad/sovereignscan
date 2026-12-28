"""Proxy-adapter core (M6b): pure logic for verdict-gated downloads.

No mitmproxy import here — the glue stays a thin, opt-in layer.
Policy: intercept known-download types AND anything unclassifiable
(fail-closed); only explicitly-safe web assets pass unscanned.
Only a COMPLETED LOW analysis is allowed through.
"""
from __future__ import annotations

from ..collector.stream import StreamAccumulator

DOWNLOAD_MIMES = {
    "application/x-dosexec", "application/vnd.microsoft.portable-executable",
    "application/x-msdownload", "application/x-msdos-program",
    "application/x-msi", "application/vnd.ms-cab-compressed",
    "application/x-iso9660-image",
    "application/x-elf", "application/x-executable", "application/x-pie-executable",
    "application/x-sharedlib", "application/x-sh", "text/x-shellscript",
    "application/x-bat", "application/x-debian-package", "application/x-rpm",
    "application/zip", "application/x-7z-compressed", "application/x-rar",
    "application/gzip", "application/x-tar", "application/octet-stream",
    "application/pdf", "application/java-archive",
    "application/vnd.android.package-archive",
}

# Explicitly-safe web assets. Anything NOT here and not a known download is
# unclassifiable -> intercepted by default.
SAFE_MIMES = {
    "text/html", "text/css", "text/javascript", "application/javascript",
    "application/json", "image/png", "image/jpeg", "image/gif", "image/webp",
    "image/svg+xml", "image/x-icon", "font/woff", "font/woff2",
    "application/font-woff",
}


def should_intercept(content_type=None, content_disposition=None, url=None,
                     intercept_unknown=True):
    if content_disposition and "attachment" in content_disposition.lower():
        return True
    ct = (content_type or "").split(";")[0].strip().lower()
    if ct in DOWNLOAD_MIMES:
        return True
    if ct in SAFE_MIMES:
        return False
    return intercept_unknown


def decide(verdict, static_status):
    """Only a COMPLETED LOW analysis passes. Everything else blocks."""
    if static_status != "completed":
        return "block"
    return "allow" if verdict == "low" else "block"


class DownloadGate:
    """Create only when intercepting; use `with` so every exit path cleans up."""

    def __init__(self, staging_dir, max_bytes):
        self.acc = StreamAccumulator(staging_dir, max_bytes)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.acc.__exit__(exc_type, exc, tb)
        return False

    def feed(self, chunk):
        self.acc.feed(chunk)

    def finish(self):
        return self.acc.finish()

    def abort(self):
        self.acc.abort()
