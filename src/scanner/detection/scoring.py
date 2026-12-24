"""Severity-weighted scoring with false-positive discipline.
The score is an input to policy — never the verdict itself."""
from __future__ import annotations

SEVERITY_WEIGHTS = {"info": 0, "low": 5, "medium": 25, "high": 60}
DETECTOR_CAP = 75
CORROBORATION_BONUS = 10
EXTRA_FINDING_CREDIT = 5


def score_findings(findings: list[dict]) -> tuple[int, dict]:
    per_detector: dict[str, list[int]] = {}
    for f in findings:
        w = SEVERITY_WEIGHTS.get(f["severity"], 0)
        if w:
            per_detector.setdefault(f["detector"], []).append(w)
    breakdown = {}
    for det, weights in per_detector.items():
        weights.sort(reverse=True)
        breakdown[det] = min(
            weights[0] + EXTRA_FINDING_CREDIT * (len(weights) - 1), DETECTOR_CAP)
    if len(breakdown) >= 2:
        breakdown["corroboration"] = CORROBORATION_BONUS
    return min(sum(breakdown.values()), 100), breakdown
