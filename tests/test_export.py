import json

from scanner.reporting import export


def _bundle(filename):
    return {"sha256": "a" * 64,
            "effective_scan": {"filename": filename, "file_type": "PDF",
                               "verdict": "high", "risk_score": 95,
                               "scanner_version": "0.5.0", "rules_version": "0.3.1"},
            "findings": [], "analyst_verdict": None, "quarantine": None,
            "quarantine_audit": [], "scan_history": []}


def test_markdown_escapes_hostile_filename():
    md = export.to_markdown(_bundle("<img src=x onerror=alert(1)>|x.pdf"))
    assert "<img" not in md          # HTML neutralized
    assert "&lt;img" in md
    assert "\\|" in md               # table pipe escaped


def test_export_json_roundtrip():
    parsed = json.loads(export.to_json(_bundle("benign.pdf")))
    assert parsed["sha256"] == "a" * 64
    assert parsed["effective_scan"]["verdict"] == "high"
