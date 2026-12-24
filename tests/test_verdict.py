from scanner.detection.verdict import assess
from scanner.evidence import make_finding


def f(det, sev):
    return make_finding(det, "X", sev, "t")


def test_incomplete_is_unknown():
    assert assess([f("a", "high")], "partial")["verdict"] == "unknown"


def test_clean_completed_is_low_not_clean():
    a = assess([], "completed")
    assert a["verdict"] == "low"
    assert "not proof" in a["reason"].lower()


def test_medium_is_review():
    assert assess([f("a", "medium")], "completed")["verdict"] == "review"


def test_strong_multi_signal_is_high():
    assert assess([f("a", "high"), f("b", "medium")], "completed")["verdict"] == "high"


def test_analyst_malicious_overrides():
    a = assess([], "completed",
               analyst={"verdict": "malicious", "created_at": "t", "rules_version": "0.1.0"})
    assert a["verdict"] == "high"


def test_analyst_benign_never_auto_cleans():
    a = assess([f("a", "high")], "completed",
               analyst={"verdict": "benign", "created_at": "t", "rules_version": "0.1.0"})
    assert a["verdict"] == "review"      # score 60 still stands
    assert "reassessed" in a["reason"].lower()
