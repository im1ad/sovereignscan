import shutil

import pytest

from scanner.behavioral import detonate as det


@pytest.mark.skipif(shutil.which("genisoimage") is None, reason="genisoimage missing")
def test_seed_iso_built(tmp_path):
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"\x7fELF")
    iso = det._build_seed(tmp_path, sample, "test-id")
    assert iso.exists() and iso.stat().st_size > 0
    assert (tmp_path / "seed" / "sample.bin").read_bytes() == b"\x7fELF"
    assert (tmp_path / "seed" / "agent.py").exists()


@pytest.mark.skipif(shutil.which("genisoimage") is None, reason="genisoimage missing")
def test_seed_ships_shared_parser(tmp_path):
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"\x7fELF")
    det._build_seed(tmp_path, sample, "test-id")
    assert (tmp_path / "seed" / "strace_parse.py").exists()
