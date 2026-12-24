"""ELF structure analysis with struct. Every offset and count comes from
attacker-controlled bytes — validate bounds before any seek or read."""
from __future__ import annotations

import struct
from pathlib import Path

from ..evidence import make_finding

ELF_MIMES = {"application/x-elf", "application/x-executable",
             "application/x-pie-executable", "application/x-sharedlib"}
PT_GNU_STACK = 0x6474E551
PF_X = 0x1
MAX_PHDRS = 1024


def analyze_elf(path: Path) -> tuple[str, list[dict]]:
    findings = []
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            ident = f.read(16)
            if len(ident) < 4 or ident[:4] != b"\x7fELF":
                return "not_elf", []
            if len(ident) < 16:
                return "error", [make_finding(
                    "elf", "ELF-ERR", "info",
                    "Truncated ELF ident; analysis incomplete")]
            ei_class, ei_data = ident[4], ident[5]
            if ei_class not in (1, 2) or ei_data not in (1, 2):
                return "error", [make_finding(
                    "elf", "ELF-ERR", "info",
                    "Invalid ELF class/endianness; analysis incomplete")]
            en = "<" if ei_data == 1 else ">"
            is64 = ei_class == 2
            fmt = en + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH")
            raw = f.read(struct.calcsize(fmt))
            if len(raw) < struct.calcsize(fmt):
                return "error", [make_finding(
                    "elf", "ELF-ERR", "info",
                    "Truncated ELF header; analysis incomplete")]
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
             e_flags, e_ehsize, e_phentsize, e_phnum,
             e_shentsize, e_shnum, e_shstrndx) = struct.unpack(fmt, raw)

            if e_shoff == 0 or e_shnum == 0:
                findings.append(make_finding(
                    "elf", "ELF-002", "low",
                    "No section header table (hinders analysis; packed/stripped trait)"))

            if e_phnum > MAX_PHDRS:
                return "error", findings + [make_finding(
                    "elf", "ELF-ERR", "info",
                    "Implausible program header count; analysis incomplete")]
            if e_phnum and e_phoff and e_phoff + e_phnum * e_phentsize <= size:
                f.seek(e_phoff)
                ph_fmt = en + ("IIQQQQQQ" if is64 else "IIIIIIII")
                phsz = struct.calcsize(ph_fmt)
                for _ in range(e_phnum):
                    chunk = f.read(e_phentsize)
                    if len(chunk) < phsz:
                        break
                    ph = struct.unpack_from(ph_fmt, chunk)
                    p_type, p_flags = (ph[0], ph[1]) if is64 else (ph[0], ph[6])
                    if p_type == PT_GNU_STACK and p_flags & PF_X:
                        findings.append(make_finding(
                            "elf", "ELF-001", "medium",
                            "Executable stack (PT_GNU_STACK PF_X) — weakens exploit mitigations"))
    except OSError:
        return "error", [make_finding(
            "elf", "ELF-ERR", "info", "ELF read failed; analysis incomplete")]
    return "parsed", findings
