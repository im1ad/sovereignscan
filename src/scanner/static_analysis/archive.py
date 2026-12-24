"""ZIP inspection via the central directory only. We NEVER extract.
Guards: zip-slip paths, compression bombs, nesting, encrypted entries.
Evidence lists are capped so a hostile archive can't flood the report."""
from __future__ import annotations

import re
import zipfile
from pathlib import Path

from ..evidence import make_finding

ARCHIVE_MIMES = {"application/zip"}
NESTED_SUFFIXES = (".zip", ".7z", ".rar", ".gz", ".tar", ".xz", ".bz2")
MAX_ENTRIES = 10000
MAX_EVIDENCE_ENTRIES = 20


def _is_traversal(name: str) -> bool:
    n = name.replace("\\", "/")
    return (".." in n.split("/")) or n.startswith("/") or bool(re.match(r"^[A-Za-z]:", n))


def analyze_archive(path: Path, *, bomb_ratio: float = 100.0,
                    bomb_min_bytes: int = 50 * 1024 * 1024) -> tuple[str, list[dict]]:
    try:
        with zipfile.ZipFile(path) as z:
            infos = z.infolist()  # central directory only — no extraction
    except zipfile.BadZipFile:
        return "error", [make_finding(
            "archive", "ARC-ERR", "info", "Invalid ZIP structure; analysis incomplete")]
    except OSError:
        return "error", [make_finding(
            "archive", "ARC-ERR", "info", "Archive read failed; analysis incomplete")]

    findings = []
    if len(infos) > MAX_ENTRIES:
        findings.append(make_finding(
            "archive", "ARC-002", "medium", "Excessive entry count", entries=len(infos)))

    total_u = sum(i.file_size for i in infos)
    total_c = sum(i.compress_size for i in infos)
    if total_u > bomb_min_bytes and total_u / max(total_c, 1) > bomb_ratio:
        findings.append(make_finding(
            "archive", "ARC-002", "high", "Compression-bomb characteristics",
            uncompressed=total_u, compressed=total_c,
            ratio=round(total_u / max(total_c, 1), 1)))

    traversal, nested, encrypted = [], [], []
    for i in infos:
        if _is_traversal(i.filename):
            traversal.append(i.filename)
        if i.filename.lower().endswith(NESTED_SUFFIXES):
            nested.append(i.filename)
        if i.flag_bits & 0x1:
            encrypted.append(i.filename)

    if traversal:
        findings.append(make_finding(
            "archive", "ARC-001", "high",
            "Archive entries escape the extraction directory (zip-slip)",
            count=len(traversal), entries=traversal[:MAX_EVIDENCE_ENTRIES]))
    if nested:
        findings.append(make_finding(
            "archive", "ARC-003", "medium",
            "Nested archives (contents not inspected at this depth)",
            count=len(nested), entries=nested[:MAX_EVIDENCE_ENTRIES]))
    if encrypted:
        findings.append(make_finding(
            "archive", "ARC-004", "info",
            "Encrypted entries — contents not inspectable",
            count=len(encrypted), entries=encrypted[:MAX_EVIDENCE_ENTRIES]))
    return "parsed", findings
