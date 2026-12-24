from scanner.detection.scoring import score_findings
from scanner.evidence import make_finding


def f(det, sev):
    return make_finding(det, "X-001", sev, "test")


def test_info_only_zero():
    assert score_findings([f("a", "info")])[0] == 0


def test_single_medium():
    assert score_findings([f("a", "medium")])[0] == 25


def test_single_high():
    assert score_findings([f("a", "high")])[0] == 60


def test_same_detector_diminishes():
    assert score_findings([f("a", "medium"), f("a", "medium")])[0] == 30


def test_corroboration_bonus():
    assert score_findings([f("a", "medium"), f("b", "medium")])[0] == 60


def test_capped_at_100():
    assert score_findings([f("a", "high"), f("b", "high"), f("c", "high")])[0] == 100
