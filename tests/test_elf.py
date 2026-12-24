import struct

from scanner.static_analysis.elf import analyze_elf


def make_elf(stack_flags=None, shoff=0x1000, shnum=1):
    ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    phnum = 1 if stack_flags is not None else 0
    hdr = struct.pack("<HHIQQQIHHHHHH",
                      2, 62, 1, 0, 64, shoff, 0, 64, 56, phnum, 64, shnum, 0)
    ph = b""
    if stack_flags is not None:
        ph = struct.pack("<IIQQQQQQ", 0x6474E551, stack_flags, 0, 0, 0, 0, 0, 16)
    return ident + hdr + ph


def ids(findings):
    return {f["rule_id"] for f in findings}


def test_executable_stack_flagged(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(make_elf(stack_flags=0x7))
    status, f = analyze_elf(p)
    assert status == "parsed"
    assert "ELF-001" in ids(f)


def test_nonexec_stack_clean(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(make_elf(stack_flags=0x6))
    _, f = analyze_elf(p)
    assert "ELF-001" not in ids(f)


def test_truncated_header(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(b"\x7fELF\x02\x01\x01\x00")
    status, _ = analyze_elf(p)
    assert status == "error"


def test_missing_section_headers(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(make_elf(shoff=0, shnum=0))
    _, f = analyze_elf(p)
    assert "ELF-002" in ids(f)


def test_non_elf_is_not_applicable(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(b"plain text, definitely not ELF")
    status, f = analyze_elf(p)
    assert status == "not_elf" and f == []


def test_truncated_magic_reports_incomplete(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(b"\x7fELF\x02")
    status, f = analyze_elf(p)
    assert status == "error"
    assert "ELF-ERR" in {x["rule_id"] for x in f}
