import zipfile

from scanner.static_analysis.archive import analyze_archive


def ids(findings):
    return {f["rule_id"] for f in findings}


def test_zip_slip(tmp_path):
    p = tmp_path / "a.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("../evil.sh", "#!/bin/sh\n")
    status, f = analyze_archive(p)
    assert status == "parsed"
    assert "ARC-001" in ids(f)


def test_bomb(tmp_path):
    p = tmp_path / "b.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("big.bin", b"\x00" * (2 * 1024 * 1024))
    _, f = analyze_archive(p, bomb_ratio=50, bomb_min_bytes=1024 * 1024)
    assert "ARC-002" in ids(f)


def test_nested(tmp_path):
    p = tmp_path / "c.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("inner.zip", b"PK\x03\x04")
    assert "ARC-003" in ids(analyze_archive(p)[1])


def test_clean_zip(tmp_path):
    p = tmp_path / "d.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("readme.txt", "hello")
    assert ids(analyze_archive(p)[1]) == set()


def test_bad_zip(tmp_path):
    p = tmp_path / "e.zip"
    p.write_bytes(b"PK\x03\x04garbage")
    assert analyze_archive(p)[0] == "error"
