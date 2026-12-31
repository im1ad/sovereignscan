from bench import metrics


def _rec(label, verdict, score=0, status="completed", findings=(), lat=0.1,
         mime="application/x-executable"):
    return {"label": label, "verdict": verdict, "risk_score": score,
            "static_status": status, "findings": list(findings),
            "static_latency_s": lat, "mime_type": mime, "split": "test"}


def test_fpr_strict_and_flag_rate():
    recs = [_rec("benign", "low"),
            _rec("benign", "review", 25, findings=["STR-002"]),
            _rec("benign", "high", 95, findings=["BEH-001"]),
            _rec("benign", "unknown", status="partial")]
    s = metrics.summarize(recs)
    assert s["n_benign"] == 4 and s["benign_conclusive"] == 3
    assert abs(s["fpr_strict"] - 1 / 3) < 1e-9
    assert abs(s["flag_rate"] - 2 / 3) < 1e-9
    assert abs(s["inconclusive_rate"] - 0.25) < 1e-9


def test_unknown_never_counted_benign():
    recs = [_rec("benign", "unknown", status="partial"),
            _rec("benign", "unknown", status="error")]
    s = metrics.summarize(recs)
    assert s["benign_conclusive"] == 0
    assert s["fpr_strict"] is None          # no conclusive benign -> undefined
    assert s["inconclusive_rate"] == 1.0


def test_runner_cfg_expands_tilde(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    from bench import runner
    cfg = runner._cfg("~/ws")
    assert str(cfg.db_path).startswith(str(tmp_path))
    assert "~" not in str(cfg.db_path)


def test_safe_name_strips_traversal_and_control():
    from bench.runner import _safe_name
    assert _safe_name("../../etc/passwd") == "passwd"
    assert _safe_name("evil\u202eexe.") != ""
    assert _safe_name("") == ""
    assert _safe_name("..") == ""


def test_safe_name_handles_backslash_traversal():
    from bench.runner import _safe_name
    assert _safe_name("..\\..\\windows\\system32\\x.exe") == "x.exe"
    assert _safe_name("/") == ""
    assert _safe_name("libfoo.so.1") == "libfoo.so.1"
