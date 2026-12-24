from scanner.static_analysis.magic import builtin_identify, identify


def test_extension_lies_content_wins(tmp_path):
    p = tmp_path / "totally-a.pdf"
    p.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)
    r = builtin_identify(p)
    assert "ELF" in r.description
    assert r.engine == "builtin"


def test_pdf(tmp_path):
    p = tmp_path / "doc.pdf"
    p.write_bytes(b"%PDF-1.7\nrest-of-file")
    assert builtin_identify(p).mime_type == "application/pdf"


def test_zip(tmp_path):
    p = tmp_path / "a.zip"
    p.write_bytes(b"PK\x03\x04" + b"\x00" * 32)
    assert builtin_identify(p).mime_type == "application/zip"


def test_unknown_is_data_not_clean(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(b"just some random bytes")
    assert builtin_identify(p).mime_type == "application/octet-stream"


def test_identify_always_returns_result(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(b"MZ" + b"\x00" * 100)
    r = identify(p)  # libmagic or fallback — either way, never empty
    assert r.description and r.mime_type
