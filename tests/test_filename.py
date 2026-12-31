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


def test_unknown_extension_is_not_a_disguise_claim():
    """POLICY CHANGE in rules 0.4.0, driven by benchmark evidence.

    This previously asserted FILE-003 fires for ANY unknown extension on
    executable content. On 2705 real Debian/Ubuntu goodware files that produced
    556 false positives (34% of shared libraries): libgomp.so.1.0.0, fsck.fat,
    python3.14, vim.basic. On Linux a dot is naming, not a type claim.

    FILE-003 detects deception of a HUMAN, which requires the extension to
    positively claim a benign type. '.weird' claims nothing. Content is still
    identified regardless of name; this rule was never the defence against
    extension-renaming.
    """
    assert "FILE-003" not in ids(check_type_mismatch("file.weird", MZ))
    assert "FILE-003" in ids(check_type_mismatch("file.pdf", MZ))


def test_extensionless_not_judged():
    # This is why scanning /usr/bin/ls stays quiet.
    assert check_type_mismatch("ls", ELF) == []


def test_unidentified_content_not_contradicted():
    assert check_type_mismatch("doc.pdf", DATA) == []


def test_elf_extension_is_executable():
    # .elf legitimately claims executable content; no disguise finding.
    assert check_type_mismatch("program.elf", ELF) == []


# --- FILE-003 false-positive regression (found by bench on real goodware) ---
from types import SimpleNamespace

from scanner.static_analysis.filename import check_type_mismatch


def _m3_magic(mime):
    return SimpleNamespace(mime_type=mime)


def _m3_ids(findings):
    return {f["rule_id"] for f in findings}


def test_versioned_sonames_not_flagged():
    for name in ("libgomp.so.1.0.0", "libnss_dns.so.2", "libmutter-18.so.0.0.0",
                 "libabsl_strerror.so.20260107.0.0"):
        assert "FILE-003" not in _m3_ids(
            check_type_mismatch(name, _m3_magic("application/x-sharedlib"))), name


def test_linux_dot_naming_not_flagged():
    for name in ("fsck.fat", "mkfs.exfat", "python3.14", "tclsh8.6",
                 "vim.basic", "sar.sysstat", "gst-inspect-1.0", "ntfs-3g.probe"):
        assert "FILE-003" not in _m3_ids(
            check_type_mismatch(name, _m3_magic("application/x-pie-executable"))), name


def test_native_module_debug_cgi_not_flagged():
    for name in ("binding.node", "libfoo.debug", "help.cgi", "admin.cgi"):
        assert "FILE-003" not in _m3_ids(
            check_type_mismatch(name, _m3_magic("application/x-sharedlib"))), name


def test_real_disguise_still_detected():
    assert "FILE-003" in _m3_ids(check_type_mismatch(
        "statement.pdf", _m3_magic("application/x-dosexec")))
    for name in ("photo.jpg", "notes.txt", "report.docx", "archive.zip"):
        assert "FILE-003" in _m3_ids(check_type_mismatch(
            name, _m3_magic("application/x-executable"))), name


def test_extensionless_still_exempt():
    assert check_type_mismatch("ls", _m3_magic("application/x-pie-executable")) == []


def test_claiming_set_excludes_executable_extensions():
    from scanner.static_analysis.filename import _CLAIMING_NON_EXECUTABLE as C
    assert "pdf" in C and "jpg" in C and "txt" in C
    assert "exe" not in C and "dll" not in C and "elf" not in C and "so" not in C
