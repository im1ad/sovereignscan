from scanner.static_analysis.pe import analyze_pe


def test_mz_stub_is_not_pe(tmp_path):
    p = tmp_path / "stub.exe"
    p.write_bytes(b"MZ" + b"\x00" * 128)
    status, _ = analyze_pe(p)
    assert status == "not_pe"      # honest: DOS stub, no PE structure


def test_corrupt_pe_does_not_crash(tmp_path):
    p = tmp_path / "bad.exe"
    p.write_bytes(b"MZ" + b"\xff" * 4096)
    status, _ = analyze_pe(p)
    assert status in ("not_pe", "error")
