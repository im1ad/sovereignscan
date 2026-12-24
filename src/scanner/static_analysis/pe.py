"""PE structure analysis via pefile.

Security posture:
- pefile parses attacker-controlled bytes; memory is bounded by the
  collector's size cap. Run as non-root, keep the library updated.
- We NEVER execute, and we NEVER claim a signature is valid. Certificate
  directory presence is evidence only (audit point 7: presence != verification).
"""
from __future__ import annotations

from pathlib import Path

from ..evidence import make_finding

PE_MIMES = {"application/x-dosexec",
            "application/vnd.microsoft.portable-executable"}
INJECTION_TRIO = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}
ENTROPY_THRESHOLD = 7.2
MIN_SECTION_BYTES = 512  # tiny sections can be high-entropy by chance


def analyze_pe(path: Path) -> tuple[str, list[dict]]:
    try:
        import pefile
    except ImportError:
        return "unavailable", [make_finding(
            "pe", "PE-000", "info",
            "pefile not installed; PE structure not analyzed")]
    try:
        pe = pefile.PE(name=str(path), fast_load=True)
    except pefile.PEFormatError:
        return "not_pe", []  # MZ stub or corrupt — honest status, not a crash
    except Exception:
        return "error", [make_finding(
            "pe", "PE-ERR", "info", "PE parsing failed; analysis incomplete")]

    findings = []
    try:
        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode(errors="replace")
            if s.SizeOfRawData >= MIN_SECTION_BYTES:
                ent = s.get_entropy()
                if ent > ENTROPY_THRESHOLD:
                    findings.append(make_finding(
                        "pe", "PE-001", "medium",
                        "High-entropy section (possible packing/encryption)",
                        section=name, entropy=round(ent, 3),
                        size=s.SizeOfRawData))
            if s.Characteristics & 0x80000000 and s.Characteristics & 0x20000000:
                findings.append(make_finding(
                    "pe", "PE-004", "medium",
                    "Section is writable and executable (packer/self-modifying trait)",
                    section=name))

        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["ENTRY_IMPORT"]])
        imports = set()
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            for imp in entry.imports:
                if imp.name:
                    imports.add(imp.name.decode(errors="replace"))
        if INJECTION_TRIO <= imports:
            findings.append(make_finding(
                "pe", "PE-002", "high",
                "Remote-injection API trio present",
                apis=sorted(INJECTION_TRIO)))

        sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
            pefile.DIRECTORY_ENTRY["ENTRY_SECURITY"]]
        if sec.VirtualAddress == 0 or sec.Size == 0:
            findings.append(make_finding(
                "pe", "PE-003", "info",
                "No embedded Authenticode certificate directory"))
        else:
            findings.append(make_finding(
                "pe", "PE-003", "info",
                "Certificate directory present — signature NOT verified",
                cert_size=sec.Size))
    except Exception:
        return "error", findings + [make_finding(
            "pe", "PE-ERR", "info", "PE directory parsing failed; incomplete")]
    finally:
        pe.close()
    return "parsed", findings
