from scanner.reporting import html_report


def _bundle(filename, detail=""):
    return {"sha256": "a" * 64,
            "effective_scan": {"filename": filename, "file_type": "PDF",
                               "verdict": "high", "risk_score": 95,
                               "scanner_version": "0.5.0", "rules_version": "0.3.1"},
            "findings": [{"severity": "high", "rule_id": "X-1",
                          "detector": "test", "description": filename}],
            "analyst_verdict": None, "quarantine": None,
            "quarantine_audit": [{"acted_at": "t", "action": "quarantine",
                                  "detail": detail}],
            "scan_history": []}


def test_html_escapes_script_in_filename_and_findings():
    out = html_report.to_html(_bundle("<script>alert(1)</script>.pdf"))
    assert "<script" not in out
    assert "&lt;script&gt;" in out


def test_html_escapes_quotes_and_audit_detail():
    out = html_report.to_html(_bundle('a"onmouseover="x',
                                      detail="<img src=x onerror=alert(1)>"))
    assert "&quot;" in out
    assert "<img" not in out


def test_html_has_restrictive_csp():
    out = html_report.to_html(_bundle("benign.pdf"))
    assert "Content-Security-Policy" in out
    assert "default-src 'none'" in out
