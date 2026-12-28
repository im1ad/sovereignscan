from scanner.main import main, scan_file


def _write_conf(tmp_path):
    conf_dir = tmp_path / "config"
    conf_dir.mkdir(exist_ok=True)
    conf = conf_dir / "scanner.yaml"
    conf.write_text(
        "paths:\n"
        "  data_dir: data\n"
        "  reports_dir: data/reports\n"
        "  quarantine_dir: quarantine\n"
        "  database: data/scanner.db\n")
    return conf


def test_cli_report_markdown(cfg, tmp_path, capsys):
    conf = _write_conf(tmp_path)
    p = tmp_path / "notes.txt"
    p.write_bytes(b"plain text notes\n")
    report, _ = scan_file(p, cfg)
    rc = main(["--config", str(conf), "report", report["sha256"], "--format", "markdown"])
    assert rc == 0
    assert "Evidence Report" in capsys.readouterr().out


def test_cli_report_json(cfg, tmp_path, capsys):
    import json
    conf = _write_conf(tmp_path)
    p = tmp_path / "notes.txt"
    p.write_bytes(b"plain text notes\n")
    report, _ = scan_file(p, cfg)
    rc = main(["--config", str(conf), "report", report["sha256"]])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["sha256"] == report["sha256"]


def test_cli_report_html(cfg, tmp_path, capsys):
    conf = _write_conf(tmp_path)
    p = tmp_path / "notes.txt"
    p.write_bytes(b"plain text notes\n")
    report, _ = scan_file(p, cfg)
    rc = main(["--config", str(conf), "report", report["sha256"], "--format", "html"])
    assert rc == 0
    assert "HTML report:" in capsys.readouterr().out
    f = cfg.reports_dir / f"{report['sha256']}.html"
    assert f.exists() and "<script" not in f.read_text()


def test_cli_dashboard(cfg, tmp_path, capsys):
    conf = _write_conf(tmp_path)
    p = tmp_path / "notes.txt"
    p.write_bytes(b"plain text notes\n")
    scan_file(p, cfg)
    rc = main(["--config", str(conf), "dashboard"])
    assert rc == 0
    assert "dashboard" in capsys.readouterr().out.lower()
