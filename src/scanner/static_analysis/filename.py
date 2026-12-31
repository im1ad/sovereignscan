"""Filename intelligence. These lists are YOUR locally owned rules.
Edit them deliberately and bump RULES_VERSION when you do.

FILE-001  double extension with a document/media lure   (medium)
FILE-002  Unicode bidi controls in the name (RTLO etc.) (high)
FILE-003  executable content under a type-claiming non-exec ext (high)
FILE-004  content contradicts a known extension         (medium)

Design note (false-positive discipline): FILE-001 only fires for known
lure extensions, FILE-003 requires a positive non-executable type
claim (not merely an unknown suffix), and FILE-004 never fires on
unidentified content —
absence of identification is not contradiction.
"""
from __future__ import annotations

from pathlib import Path

from ..evidence import make_finding
from .magic import MagicResult

EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".ps1", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".wsh", ".msi", ".msp", ".jar",
    ".lnk", ".dll", ".cpl", ".hta",
    ".elf", ".so", ".o", ".ko",
}

LURE_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf",
    "csv", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "avi",
    "mkv", "zip", "rar", "7z", "iso", "html", "htm",
}

# Bidi overrides/isolates + LRM/RLM. U+202E (RTLO) is the classic trick.
BIDI_CONTROLS = set("\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
                    "\u2066\u2067\u2068\u2069")

_PE_MIMES = {"application/x-dosexec",
             "application/vnd.microsoft.portable-executable"}
_ELF_MIMES = {"application/x-elf", "application/x-executable",
              "application/x-pie-executable", "application/x-sharedlib"}
EXECUTABLE_MIMES = _PE_MIMES | _ELF_MIMES

_OOXML = {"application/zip",
          "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
          "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
          "application/vnd.openxmlformats-officedocument.presentationml.presentation"}
_OLE = {"application/x-ole-storage"}

EXPECTED_MIME = {
    ".pdf": {"application/pdf"},
    ".doc": _OLE, ".xls": _OLE, ".ppt": _OLE,
    ".docx": _OOXML, ".xlsx": _OOXML, ".pptx": _OOXML,
    ".png": {"image/png"}, ".jpg": {"image/jpeg"}, ".jpeg": {"image/jpeg"},
    ".gif": {"image/gif"},
    ".zip": {"application/zip"}, ".gz": {"application/gzip"},
    ".exe": _PE_MIMES, ".scr": _PE_MIMES, ".com": _PE_MIMES, ".dll": _PE_MIMES,
    ".elf": _ELF_MIMES,
}

# Content we cannot identify must not be treated as a contradiction.
UNIDENTIFIED_MIMES = {"application/octet-stream", "inode/x-empty"}

# FILE-003 discipline: the extension must POSITIVELY claim a non-executable
# type. On Linux, dots in program names are naming, not type claims:
# libgomp.so.1.0.0, fsck.fat, python3.14, vim.basic, binding.node, x.debug.
# Absence of a known executable extension is not a claim of disguise.
_CLAIMING_NON_EXECUTABLE = (
    set(LURE_EXTENSIONS)
    | {e.lstrip(".") for e, mimes in EXPECTED_MIME.items()
       if not (mimes & EXECUTABLE_MIMES)}
)


def analyze_filename(filename: str) -> list[dict]:
    findings = []

    present = sorted({c for c in filename if c in BIDI_CONTROLS})
    if present:
        findings.append(make_finding(
            "filename", "FILE-002", "high",
            "Filename contains Unicode bidirectional controls "
            "(display spoofing, e.g. RTLO)",
            characters=[f"U+{ord(c):04X}" for c in present],
        ))

    parts = filename.lower().lstrip(".").split(".")
    if (len(parts) >= 3
            and f".{parts[-1]}" in EXECUTABLE_EXTENSIONS
            and parts[-2] in LURE_EXTENSIONS):
        findings.append(make_finding(
            "filename", "FILE-001", "medium",
            "Double extension: document/media lure followed by an "
            "executable extension",
            lure_extension=parts[-2], final_extension=parts[-1],
        ))

    return findings


def check_type_mismatch(filename: str, magic: MagicResult) -> list[dict]:
    ext = Path(filename).suffix.lower()
    if not ext:
        # Extensionless names (typical on Linux) cannot be judged by name.
        return []
    mime = magic.mime_type

    if (mime in EXECUTABLE_MIMES
            and ext.lstrip(".") in _CLAIMING_NON_EXECUTABLE):
        return [make_finding(
            "filename", "FILE-003", "high",
            "Executable content disguised with a non-executable extension",
            claimed_extension=ext, detected_mime=mime,
        )]

    expected = EXPECTED_MIME.get(ext)
    if expected and mime not in expected and mime not in UNIDENTIFIED_MIMES:
        return [make_finding(
            "filename", "FILE-004", "medium",
            "File content does not match the type claimed by its extension",
            claimed_extension=ext, expected_mime=sorted(expected),
            detected_mime=mime,
        )]

    return []
