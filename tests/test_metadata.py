from scanner.collector.metadata import collect_metadata


def test_basic_facts(tmp_path):
    p = tmp_path / "Report.PDF"
    p.write_bytes(b"hello")
    m = collect_metadata(p)
    assert m.size_bytes == 5
    assert m.extension == ".pdf"          # normalized, but only a claim
    assert m.partial_download_hint is False
    assert m.is_symlink is False


def test_partial_download_hint(tmp_path):
    p = tmp_path / "setup.exe.crdownload"
    p.write_bytes(b"x")
    assert collect_metadata(p).partial_download_hint is True


def test_hostile_filename_preserved_as_data(tmp_path):
    # POSIX filenames may contain any byte except '/' and NUL.
    # '</script>' cannot be a single filename — the '/' is a path separator.
    # Use a slash-free XSS payload instead.
    name = "<img src=x onerror=alert(1)>.pdf"
    p = tmp_path / name
    p.write_bytes(b"x")
    m = collect_metadata(p)
    # Stored raw (evidence integrity); escaping happens at render boundaries.
    assert m.filename == name
