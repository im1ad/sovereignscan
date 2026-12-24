"""Bounded string extraction: at most MAX_BYTES from the start of the file.
Strings are indicators, not proof — M3 correlates them with other evidence."""
from __future__ import annotations

import re
from pathlib import Path

from ..evidence import make_finding

MAX_BYTES = 4 * 1024 * 1024
_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
_URL = re.compile(r"https?://[^\s\"'<>]{4,}")

WATCHLIST = [
    (b"powershell -enc", "encoded PowerShell"),
    (b"cmd.exe /c", "cmd one-liner"),
    (b"base64 -d", "base64 decode"),
    (b"chmod +x", "make executable"),
    (b"/etc/shadow", "credential file access"),
    (b"authorized_keys", "SSH persistence"),
]

# Harmless industry-standard AV test signature (a test artifact, not malware).
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def analyze_strings(path: Path) -> tuple[str, list[dict]]:
    try:
        with path.open("rb") as f:
            data = f.read(MAX_BYTES)
    except OSError:
        return "error", [make_finding(
            "strings", "STR-ERR", "info", "String extraction failed; incomplete")]

    findings = []
    if EICAR in data:
        findings.append(make_finding(
            "strings", "STR-003", "info",
            "EICAR anti-malware test signature (harmless test artifact)"))
    text = [m.decode(errors="replace") for m in _ASCII.findall(data)]
    urls = sorted({u for s in text for u in _URL.findall(s)})
    if urls:
        findings.append(make_finding(
            "strings", "STR-001", "info", "Embedded URLs",
            count=len(urls), sample=urls[:10]))
    low = data.lower()
    hits = [label for frag, label in WATCHLIST if frag in low]
    if hits:
        findings.append(make_finding(
            "strings", "STR-002", "medium",
            "Suspicious command/path fragments", matched=hits))
    return "parsed", findings
