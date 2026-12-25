from scanner.static_analysis.filename import analyze_filename, check_type_mismatch
from scanner.static_analysis.magic import MagicResult


def ids(findings):
    return {f["rule_id"] for f in findings}


def test_double_extension():
    assert "FILE-001" in ids(analyze_filename("invoice.pdf.exe"))


def test_double_extension_case_insensitive():
    assert "FILE-001" in ids(analyze_filename("INVOICE.PDF.EXE"))


def test_single_extension_clean():
    assert analyze_filename("report.pdf") == []
    assert analyze_filename("setup.exe") == []


def test_tar_gz_not_flagged():
    assert "FILE-001" not in ids(analyze_filename("backup.tar.gz"))


def test_rtlo():
    assert "FILE-002" in ids(analyze_filename("invoice\u202efdp.exe"))


def test_bidi_isolates():
    assert "FILE-002" in ids(analyze_filename("a\u2066b.exe"))


def test_clean_name():
    assert analyze_filename("notes.txt") == []


MZ = MagicResult("DOS/PE executable (MZ header)", "application/x-dosexec", "builtin")
PDF = MagicResult("PDF document", "application/pdf", "builtin")
ELF = MagicResult("ELF executable/object", "application/x-elf", "builtin")
DATA = MagicResult("data", "application/octet-stream", "builtin")


def test_executable_disguised_as_pdf():
    f = check_type_mismatch("invoice.pdf", MZ)
    assert "FILE-003" in ids(f)
    assert f[0]["severity"] == "high"


def test_matching_pdf_no_finding():
    assert check_type_mismatch("doc.pdf", PDF) == []


def test_exe_claiming_but_elf_content():
    assert "FILE-004" in ids(check_type_mismatch("tool.exe", ELF))


def test_unknown_extension_executable_content():
    assert "FILE-003" in ids(check_type_mismatch("file.weird", MZ))


def test_extensionless_not_judged():
    # This is why scanning /usr/bin/ls stays quiet.
    assert check_type_mismatch("ls", ELF) == []


def test_unidentified_content_not_contradicted():
    assert check_type_mismatch("doc.pdf", DATA) == []


def test_elf_extension_is_executable():
    # .elf legitimately claims executable content; no disguise finding.
    assert check_type_mismatch("program.elf", ELF) == []
