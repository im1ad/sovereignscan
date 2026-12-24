"""Collect facts about a file. The extension is recorded as a *claim*
for later mismatch detection — never used to decide file type."""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

PARTIAL_SUFFIXES = {".part", ".crdownload", ".partial", ".download"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class FileMetadata:
    filename: str
    source_path: str      # path as presented to the scanner (the claim)
    resolved_path: str    # after symlink resolution (what we actually read)
    size_bytes: int
    mtime_utc: str
    collected_at_utc: str
    extension: str
    partial_download_hint: bool
    is_symlink: bool

    def to_dict(self) -> dict:
        return asdict(self)


def collect_metadata(path: Path) -> FileMetadata:
    st = path.stat()  # follows symlinks: content analysis targets the real bytes
    ext = path.suffix.lower()
    return FileMetadata(
        filename=path.name,
        source_path=str(path.absolute()),
        resolved_path=str(path.resolve()),
        size_bytes=st.st_size,
        mtime_utc=datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds"),
        collected_at_utc=utc_now(),
        extension=ext,
        partial_download_hint=ext in PARTIAL_SUFFIXES,
        is_symlink=path.is_symlink(),
    )
