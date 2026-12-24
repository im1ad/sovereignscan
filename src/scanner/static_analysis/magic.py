"""File-type identification from content, not names.

Primary: python-magic (thin wrapper over the system libmagic).
Fallback: built-in signature table, so the scanner degrades gracefully
and tests stay deterministic if libmagic is unavailable.

Security note: parsers read attacker-controlled bytes. libmagic inspects
a bounded prefix and never executes anything — but keep it updated, and
never run the scanner as root.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

# (offset, signature, description, mime)
# "MZ" only proves a DOS stub. Real PE validation happens in M2 (pe.py).
BUILTIN_SIGNATURES = [
    (0, b"\x7fELF", "ELF executable/object", "application/x-elf"),
    (0, b"MZ", "DOS/PE executable (MZ header)", "application/x-dosexec"),
    (0, b"%PDF-", "PDF document", "application/pdf"),
    (0, b"PK\x03\x04", "ZIP archive", "application/zip"),
    (0, b"PK\x05\x06", "ZIP archive (empty)", "application/zip"),
    (0, b"\x1f\x8b", "gzip compressed data", "application/gzip"),
    (0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "application/x-7z-compressed"),
    (0, b"Rar!\x1a\x07", "RAR archive", "application/x-rar"),
    (0, b"\x89PNG\r\n\x1a\n", "PNG image", "image/png"),
    (0, b"\xff\xd8\xff", "JPEG image", "image/jpeg"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 compound document (legacy Office)",
     "application/x-ole-storage"),
    (0, b"{\\rtf", "Rich Text Format", "application/rtf"),
]


@dataclass(frozen=True)
class MagicResult:
    description: str
    mime_type: str
    engine: str  # "libmagic" | "builtin"

    def to_dict(self) -> dict:
        return asdict(self)


def _libmagic_identify(path: Path) -> MagicResult | None:
    try:
        import magic
    except ImportError:
        return None
    try:
        desc = magic.from_file(str(path))
        mime = magic.from_file(str(path), mime=True)
    except magic.MagicException:
        return None
    return MagicResult(desc, mime, "libmagic")


def builtin_identify(path: Path) -> MagicResult:
    with path.open("rb") as f:
        head = f.read(4096)  # bounded read, never the whole file
    for offset, sig, desc, mime in BUILTIN_SIGNATURES:
        if head[offset:offset + len(sig)] == sig:
            return MagicResult(desc, mime, "builtin")
    return MagicResult("data (no known signature)", "application/octet-stream", "builtin")


def identify(path: Path) -> MagicResult:
    return _libmagic_identify(path) or builtin_identify(path)
